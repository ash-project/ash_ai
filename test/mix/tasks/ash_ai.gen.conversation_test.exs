# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule Mix.Tasks.AshAi.Gen.ChatTest do
  use ExUnit.Case

  import Igniter.Test
  import Igniter.Project.Module, only: [module_exists: 2]

  setup do
    %{argv: ["--user", "MyApp.Accounts.User", "--extend", "ets"]}
  end

  test "adds req_llm as a dependency", %{argv: argv} do
    phx_test_project()
    |> Igniter.compose_task("ash_ai.gen.chat", argv)
    |> assert_has_patch("mix.exs", """
    + |      {:req_llm, "~> 1.18"},
    """)
  end

  test "--live flag doesnt explode", %{argv: argv} do
    argv = argv ++ ["--live"]

    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    assert igniter |> module_exists(Test.Chat.Conversation) |> elem(0)
    assert igniter |> module_exists(Test.Chat.Message) |> elem(0)
    assert igniter |> module_exists(TestWeb.ChatLive) |> elem(0)
  end

  test "--live with --domain uses domain suffix for LiveView module name", %{argv: argv} do
    argv = argv ++ ["--live", "--domain", "Test.SupportChat"]

    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    assert igniter |> module_exists(TestWeb.SupportChatLive) |> elem(0)
  end

  test "--live-component generates component with name derived from --domain", %{argv: argv} do
    argv = argv ++ ["--live-component", "--domain", "Test.SupportChat"]

    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    assert igniter |> module_exists(TestWeb.SupportChatComponent) |> elem(0)
  end

  test "--route option sets the live route path in router.ex", %{argv: argv} do
    argv = argv ++ ["--live", "--live-component", "--domain", "Test.SupportChat"]
    argv = argv ++ ["--route", "/support/chat", "--provider", "openai"]

    phx_test_project()
    |> Igniter.Project.Module.find_and_update_module!(TestWeb.Router, fn zipper ->
      {:ok,
       Igniter.Code.Common.add_code(zipper, """
       ash_authentication_live_session :authenticated do
       end
       """)}
    end)
    |> apply_igniter!()
    |> Igniter.compose_task("ash_ai.gen.chat", argv)
    |> assert_has_patch("lib/test_web/router.ex", """
    +|live "/support/chat", SupportChatLive
    +|live "/support/chat/:conversation_id", SupportChatLive
    """)
    |> assert_has_patch("config/runtime.exs", """
    + |config :req_llm, openai_api_key: System.get_env("OPENAI_API_KEY")
    """)
    |> apply_igniter!()
  end

  test "default provider is openai when --provider is not supplied", %{argv: argv} do
    argv = argv ++ ["--live"]

    phx_test_project()
    |> Igniter.compose_task("ash_ai.gen.chat", argv)
    |> assert_has_patch("config/runtime.exs", """
    + |config :req_llm, openai_api_key: System.get_env("OPENAI_API_KEY")
    """)
    |> apply_igniter!()
  end

  test "generated respond change handles stream errors and keeps accumulator shapes safe", %{
    argv: argv
  } do
    argv = argv ++ ["--live"]

    phx_test_project()
    |> Igniter.compose_task("ash_ai.gen.chat", argv)
    |> assert_has_patch("lib/test/chat/message/changes/respond.ex", """
    |%{text: initial_text, tool_calls: [], tool_results: [], stream_error: nil, result: nil},
    """)
    |> assert_has_patch("lib/test/chat/message/changes/respond.ex", """
    |%{acc | tool_calls: append_event(acc.tool_calls, tool_call)}
    """)
    |> assert_has_patch("lib/test/chat/message/changes/respond.ex", """
    |defp append_event(items, value) when is_list(items), do: items ++ [value]
    """)
    |> assert_has_patch("lib/test/chat/message/changes/respond.ex", """
    |{:error, reason}, acc ->
    |  %{acc | stream_error: reason}
    """)
    |> assert_has_patch("lib/test/chat/message/changes/respond.ex", """
    |if reply || awaiting || final_state.stream_error ||
    """)
    |> assert_has_patch("lib/test/chat/message/changes/respond.ex", """
    |defp stream_error_text(:max_iterations_reached) do
    """)
  end

  test "generated replies can wait on the user and continue", %{argv: argv} do
    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv ++ ["--live", "--live-component"])
      |> apply_igniter!()

    content = fn path -> igniter.rewrite.sources[path] |> Rewrite.Source.get(:content) end
    message = content.("lib/test/chat/message.ex")
    respond = content.("lib/test/chat/message/changes/respond.ex")

    # The reply records what it waits on, and the user's message can continue it
    assert message =~ "attribute :awaiting, :map"
    assert message =~ "attribute :resume_requested, :boolean"

    assert message =~
             ~r/update :resume do.*set_attribute\(:resume_requested, true\).*run_oban_trigger\(:respond\)/s

    # Decisions add to those kept from before
    assert message =~ "coalesce(?, '{}'::jsonb) || ?"
    # Only while the reply waits, which it stops doing once it streams again
    assert message =~ "resume_requested and not is_nil(response.awaiting)"
    assert message =~ ~r/upsert_fields[ (]\[:complete, :awaiting\]/
    assert message =~ "response_to_id: message.response_to_id"
    assert content.("lib/test/chat.ex") =~ ~r/define[ (]:resume_message/

    # Continuing appends to the same reply, which replays after its message
    assert respond =~ "Ash.Query.filter(response_to_id == ^message.id)"
    assert respond =~ "Ash.Query.filter(is_nil(response_to_id) or response_to_id != ^message.id)"
    assert respond =~ "approvals: approvals(message.approvals)"
    assert respond =~ "# approve_tool_call: fn _call, _context -> :ask end"
    assert respond =~ "defp awaiting(%{status: :paused, paused_calls: paused})"
    assert respond =~ "force_change_attribute(:resume_requested, false)"

    for path <- ["lib/test_web/live/chat_live.ex", "lib/test_web/chat_component.ex"] do
      ui = content.(path)
      assert ui =~ ~s|<% %{"type" => "authorization", "servers" => servers} -> %>|
      assert ui =~ "action={mcp_authorize_path()}"
      # Only the latest reply, the stream's first message, shows them
      assert ui =~ ~s|"chat group",|
      assert ui =~ "group-first:flex"
      assert ui =~ ~s|def handle_event("approve_tool_calls"|
      assert ui =~ "resume_message(id, %{approvals: approvals},"
      assert {:ok, _ast} = Code.string_to_quoted(ui)
    end

    assert content.("lib/test_web/live/chat_live.ex") =~
             ~s|value={~p"/chat/\#{@conversation.id}"}|

    assert content.("lib/test_web/chat_component.ex") =~ "value={@return_to}"
    assert content.("lib/test_web/chat_component.ex") =~ "phx-target={@myself}"
  end

  test "generated chat stores each reply's turn as transcript parts and replays them", %{
    argv: argv
  } do
    argv = argv ++ ["--live"]

    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    content = fn path -> igniter.rewrite.sources[path] |> Rewrite.Source.get(:content) end
    respond = content.("lib/test/chat/message/changes/respond.ex")
    message = content.("lib/test/chat/message.ex")

    assert message =~ "attribute :parts, {:array, :map}"
    assert message =~ "attribute :prompt_fingerprint, :string"
    assert message =~ "argument(:parts, {:array, :map})"

    assert respond =~ "{:message, turn}, acc ->"
    assert respond =~ "Transcript.to_parts([turn], reasoning: @store_reasoning)"
    assert respond =~ "Transcript.from_parts(parts)"
    assert respond =~ "Transcript.strip_reasoning()"
    # Replies stored before parts existed still replay as text
    assert respond =~ "Context.assistant(text || \"\")"
    # Tool results with images are stored for display without their data
    assert respond =~ "content: AshAi.ChatUI.Tools.storable_content(content)"

    {modules, diagnostics} = Code.with_diagnostics(fn -> Code.compile_string(respond) end)
    assert [{Test.Chat.Message.Changes.Respond, _}] = modules
    assert diagnostics == []
  after
    :code.purge(Test.Chat.Message.Changes.Respond)
    :code.delete(Test.Chat.Message.Changes.Respond)
  end

  test "--live with --user guards unauthenticated actor-required flows", %{argv: argv} do
    argv = argv ++ ["--live"]

    phx_test_project()
    |> Igniter.compose_task("ash_ai.gen.chat", argv)
    |> assert_has_patch("lib/test_web/live/chat_live.ex", """
    |if @actor_required? && is_nil(socket.assigns.current_user) do
    """)
    |> assert_has_patch("lib/test_web/live/chat_live.ex", """
    |{:noreply, put_flash(socket, :error, "You must sign in to send messages")}
    """)
    |> assert_has_patch("lib/test_web/live/chat_live.ex", """
    ||> put_flash(:error, "You must sign in to access conversations")
    """)
    |> apply_igniter!()
  end

  test "generated UIs load message history as the current user", %{argv: argv} do
    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv ++ ["--live", "--live-component"])
      |> apply_igniter!()

    for path <- ["lib/test_web/live/chat_live.ex", "lib/test_web/chat_component.ex"] do
      content = igniter.rewrite.sources[path] |> Rewrite.Source.get(:content)

      # Message reads are scoped to the conversation's owner
      assert content =~
               ~r/message_history!\(\s*conversation\.id,\s*actor: socket\.assigns\.current_user/
    end
  end

  test "--user adds ownership authorization policies to the generated chat resources", %{
    argv: argv
  } do
    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    conversation =
      igniter.rewrite.sources["lib/test/chat/conversation.ex"] |> Rewrite.Source.get(:content)

    assert conversation =~ "Ash.Policy.Authorizer"
    assert conversation =~ "bypass AshAi.Checks.ActorIsAshAi"
    assert conversation =~ "authorize_if(relating_to_actor(:user))"
    assert conversation =~ "authorize_if(relates_to_actor_via(:user))"

    # The `:name_conversation` scheduler has no actor
    assert conversation =~ "bypass AshOban.Checks.AshObanInteraction"
    assert conversation =~ "shared_context [:ash_oban?]"

    message =
      igniter.rewrite.sources["lib/test/chat/message.ex"] |> Rewrite.Source.get(:content)

    assert message =~ "Ash.Policy.Authorizer"
    assert message =~ "bypass AshAi.Checks.ActorIsAshAi"
    assert message =~ "bypass AshOban.Checks.AshObanInteraction"
    assert message =~ "authorize_if(relates_to_actor_via([:conversation, :user]))"
  end

  test "generated name change sends the conversation as a single transcript", %{argv: argv} do
    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    generate_name =
      igniter.rewrite.sources["lib/test/chat/conversation/changes/generate_name.ex"]
      |> Rewrite.Source.get(:content)

    assert generate_name =~
             ~s|Context.user("<conversation>\\n" <> transcript <> "\\n</conversation>")|

    refute generate_name =~ "Context.assistant"

    {modules, diagnostics} = Code.with_diagnostics(fn -> Code.compile_string(generate_name) end)
    assert [{Test.Chat.Conversation.Changes.GenerateName, _}] = modules
    assert diagnostics == []
  after
    :code.purge(Test.Chat.Conversation.Changes.GenerateName)
    :code.delete(Test.Chat.Conversation.Changes.GenerateName)
  end

  test "when --user is not provided, generated conversation create action does not relate actor" do
    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", ["--live"])
      |> apply_igniter!()

    conversation_content =
      igniter.rewrite.sources["lib/test/chat/conversation.ex"]
      |> Rewrite.Source.get(:content)

    refute conversation_content =~ "change relate_actor(:user)"
    refute conversation_content =~ "shared_context"
  end

  test "generated chat domain includes AshAi extension and starter tools", %{argv: argv} do
    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    chat_content =
      igniter.rewrite.sources["lib/test/chat.ex"]
      |> Rewrite.Source.get(:content)

    assert chat_content =~ "use Ash.Domain"
    assert chat_content =~ "AshPhoenix"
    assert chat_content =~ "AshAi"
    assert chat_content =~ "tools do"

    assert chat_content =~
             "tool :chat_list_conversations, Test.Chat.Conversation, :my_conversations do"

    assert chat_content =~ "tool :chat_message_history, Test.Chat.Message, :for_conversation do"
  end

  test "generated starter tools use :read when --user is not provided" do
    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", [])
      |> apply_igniter!()

    chat_content =
      igniter.rewrite.sources["lib/test/chat.ex"]
      |> Rewrite.Source.get(:content)

    assert chat_content =~ "tool :chat_list_conversations, Test.Chat.Conversation, :read do"
  end

  test "generated UI delegates tool extraction to AshAi.ChatUI.Tools with warning handling", %{
    argv: argv
  } do
    argv = argv ++ ["--live", "--live-component"]

    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> apply_igniter!()

    live_content =
      igniter.rewrite.sources["lib/test_web/live/chat_live.ex"]
      |> Rewrite.Source.get(:content)

    component_content =
      igniter.rewrite.sources["lib/test_web/chat_component.ex"]
      |> Rewrite.Source.get(:content)

    assert live_content =~ "@chat_ui_tools AshAi.ChatUI.Tools"
    assert live_content =~ "defp tool_calls(message), do: safe_extract(message).tool_calls"
    assert live_content =~ "defp tool_results(message), do: safe_extract(message).tool_results"
    assert live_content =~ "put_flash(:warning, \"Some tool call data could not be displayed.\")"
    assert live_content =~ "Phoenix.Flash.get(@flash, :warning)"
    assert live_content =~ "tool_call.arguments_preview"
    assert live_content =~ "tool_result.content_preview"
    refute live_content =~ "defp normalize_tool_call_arguments("
    refute live_content =~ "defp tool_result_preview("

    assert component_content =~ "@chat_ui_tools AshAi.ChatUI.Tools"
    assert component_content =~ "defp tool_calls(message), do: safe_extract(message).tool_calls"

    assert component_content =~
             "defp tool_results(message), do: safe_extract(message).tool_results"

    assert component_content =~
             "put_flash(:warning, \"Some tool call data could not be displayed.\")"

    assert component_content =~ "Phoenix.Flash.get(@flash, :warning)"
    assert component_content =~ "tool_call.arguments_preview"
    assert component_content =~ "tool_result.content_preview"
    refute component_content =~ "defp normalize_tool_call_arguments("
    refute component_content =~ "defp tool_result_preview("
  end

  test "generated UI renders Markdown with MDEx and highlights code with Lumis", %{argv: argv} do
    argv = argv ++ ["--live", "--live-component"]

    igniter =
      phx_test_project()
      |> Igniter.compose_task("ash_ai.gen.chat", argv)
      |> assert_has_patch("mix.exs", """
      + |{:mdex, "~> 0.16"}
      """)
      |> assert_has_patch("mix.exs", """
      + |{:mdex_native, "~> 0.5"}
      """)
      |> assert_has_patch("mix.exs", """
      + |{:lumis, "~> 0.10"}
      """)
      |> assert_has_patch("mix.exs", """
      + |{:lumis_wasm_bundle_common, "~> 0.1"}
      """)
      |> assert_has_patch("config/config.exs", """
      + |config :mdex_native, syntax_highlighter: :lumis
      """)
      |> apply_igniter!()

    for path <- ["lib/test_web/live/chat_live.ex", "lib/test_web/chat_component.ex"] do
      content = igniter.rewrite.sources[path] |> Rewrite.Source.get(:content)
      assert content =~ "engine: :lumis"
      assert content =~ ~s(themes: [light: "github_light", dark: "github_dark"])
    end
  end

  describe "in a project that already has mdex" do
    test "adds the parser when mdex needs one", %{argv: argv} do
      define_mdex_parser()
      mix_exs = gen_chat_with_deps(argv, [{:mdex, "~> 0.7"}])

      assert mix_exs =~ ~s({:mdex, "~> 0.7"})
      assert mix_exs =~ ~s({:mdex_native, "~> 0.5"})
    end

    test "doesn't add the parser when mdex is older than 0.16", %{argv: argv} do
      mix_exs = gen_chat_with_deps(argv, [{:mdex, "~> 0.7"}])

      assert mix_exs =~ ~s({:mdex, "~> 0.7"})
      refute mix_exs =~ ":mdex_native"
      assert mix_exs =~ ":lumis_wasm_bundle_common"
    end

    test "keeps the parser the project already has", %{argv: argv} do
      define_mdex_parser()
      mix_exs = gen_chat_with_deps(argv, [{:mdex, "~> 0.16"}, {:mdex_pure, "~> 0.1"}])

      assert mix_exs =~ ~s({:mdex_pure, "~> 0.1"})
      refute mix_exs =~ ":mdex_native"
    end
  end

  # The generator looks for this module to tell if the installed mdex needs a parser
  defp define_mdex_parser do
    Module.create(MDEx.Parser, nil, Macro.Env.location(__ENV__))

    on_exit(fn ->
      :code.purge(MDEx.Parser)
      :code.delete(MDEx.Parser)
    end)
  end

  defp gen_chat_with_deps(argv, deps) do
    igniter =
      deps
      |> Enum.reduce(phx_test_project(), &Igniter.Project.Deps.add_dep(&2, &1))
      |> apply_igniter!()
      |> Igniter.compose_task("ash_ai.gen.chat", argv ++ ["--live"])
      |> apply_igniter!()

    Rewrite.Source.get(igniter.rewrite.sources["mix.exs"], :content)
  end
end
