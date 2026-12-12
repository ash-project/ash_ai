# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAi.ToolLoopTest do
  use ExUnit.Case, async: true

  alias AshAi.ToolLoop
  alias ReqLLM.Context

  defmodule TestResource do
    use Ash.Resource,
      domain: AshAi.ToolLoopTest.TestDomain,
      data_layer: Ash.DataLayer.Ets

    ets do
      private?(true)
    end

    actions do
      default_accept([:*])

      action :echo, :string do
        argument :message, :string, allow_nil?: true

        run fn input, _ctx ->
          {:ok, "echo: #{input.arguments.message || "ok"}"}
        end
      end
    end
  end

  defmodule TestDomain do
    use Ash.Domain, extensions: [AshAi]

    resources do
      resource TestResource
    end

    tools do
      tool :echo_tool, TestResource, :echo
    end
  end

  defmodule FakeReqLLMStreamError do
    def stream_text(_model, _messages, _opts \\ []), do: {:error, :stream_failed}
  end

  defmodule FakeReqLLMMalformedToolArguments do
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      if count == 0 do
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             %ReqLLM.StreamChunk{
               type: :tool_call,
               name: "echo_tool",
               arguments: "{not_valid_json",
               metadata: %{}
             },
             ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      else
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.text("done"),
             ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      end
    end
  end

  defmodule FakeReqLLMCallIdOnly do
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      if count == 0 do
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.tool_call("echo_tool", %{"input" => %{"message" => "hi"}}, %{
               "call_id" => "call_from_chunk",
               "index" => 0
             }),
             ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      else
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.text("done"),
             ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      end
    end
  end

  defmodule FakeReqLLMSequentialToolCalls do
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      case count do
        0 ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.tool_call("echo_tool", %{"input" => %{"message" => "first"}}, %{
                 id: "call_1",
                 index: 0
               }),
               ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}

        1 ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.tool_call(
                 "echo_tool",
                 %{"input" => %{"message" => "second"}},
                 %{
                   id: "call_2",
                   index: 0
                 }
               ),
               ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}

        _ ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.text("done"),
               ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}
      end
    end
  end

  defmodule FakeReqLLMRepeatedToolCalls do
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      case count do
        0 ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.tool_call("echo_tool", %{"input" => %{"message" => "first"}}, %{
                 id: "call_1",
                 index: 0
               }),
               ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}

        1 ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.tool_call(
                 "echo_tool",
                 %{"input" => %{"message" => "first_again"}},
                 %{
                   id: "call_1",
                   index: 0
                 }
               ),
               ReqLLM.StreamChunk.tool_call(
                 "echo_tool",
                 %{"input" => %{"message" => "second"}},
                 %{
                   id: "call_2",
                   index: 1
                 }
               ),
               ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}

        _ ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.text("done"),
               ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}
      end
    end
  end

  defmodule FakeReqLLMToolCallsWithInterleavedText do
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      case count do
        0 ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.text("First tool pass."),
               ReqLLM.StreamChunk.tool_call("echo_tool", %{"input" => %{"message" => "first"}}, %{
                 id: "call_1",
                 index: 0
               }),
               ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}

        1 ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.text("Second tool pass."),
               ReqLLM.StreamChunk.tool_call(
                 "echo_tool",
                 %{"input" => %{"message" => "second"}},
                 %{
                   id: "call_2",
                   index: 0
                 }
               ),
               ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}

        _ ->
          {:ok,
           %ReqLLM.StreamResponse{
             stream: [
               ReqLLM.StreamChunk.text("done"),
               ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
             ],
             metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
             cancel: fn -> :ok end,
             model: "openai:gpt-4o",
             context: ReqLLM.Context.new([])
           }}
      end
    end
  end

  defmodule FakeReqLLMExtraTool do
    def stream_text(_model, _messages, opts \\ []) do
      send(self(), {:extra_tool_stream_opts, opts})
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      if count == 0 do
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.tool_call("plain_extra_tool", %{"message" => "hello"}, %{
               id: "call_extra",
               index: 0
             }),
             ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      else
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.text("done"),
             ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      end
    end
  end

  defmodule FakeReqLLMRequestMessagesCapture do
    def stream_text(_model, messages, _opts \\ []) do
      send(self(), {:tool_loop_request_messages, messages})
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      stream =
        if count == 0 do
          [
            ReqLLM.StreamChunk.tool_call("plain_extra_tool", %{"message" => "hello"}, %{
              id: "call_extra",
              index: 0
            }),
            ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
          ]
        else
          [
            ReqLLM.StreamChunk.text("done"),
            ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
          ]
        end

      {:ok,
       %ReqLLM.StreamResponse{
         stream: stream,
         metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
         cancel: fn -> :ok end,
         model: "openai:gpt-4o",
         context: ReqLLM.Context.new([])
       }}
    end
  end

  defmodule FakeReqLLMUsageReporter do
    @moduledoc """
    Returns a stream_response per call with a real `MetadataHandle` pid
    that resolves to the per-call usage map. The first call simulates a
    tool-call iteration (input 100 / output 20); the second simulates the
    final-answer iteration (input 130 / output 40). `ToolLoop.run` should
    surface the sum on `Result.usage`.
    """

    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      {handle, body} =
        case count do
          0 ->
            {usage_handle(%{input_tokens: 100, output_tokens: 20, total_cost: 0.05}),
             [
               ReqLLM.StreamChunk.tool_call("echo_tool", %{"input" => %{"message" => "hi"}}, %{
                 id: "call_usage_1",
                 index: 0
               }),
               ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
             ]}

          _ ->
            {usage_handle(%{input_tokens: 130, output_tokens: 40, total_cost: 0.07}),
             [
               ReqLLM.StreamChunk.text("done"),
               ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
             ]}
        end

      {:ok,
       %ReqLLM.StreamResponse{
         stream: body,
         metadata_handle: handle,
         cancel: fn -> :ok end,
         model: "openai:gpt-4o",
         context: ReqLLM.Context.new([])
       }}
    end

    defp usage_handle(usage) do
      {:ok, pid} = ReqLLM.StreamResponse.MetadataHandle.start_link(fn -> %{usage: usage} end)
      pid
    end
  end

  defmodule FakeReqLLMStreamOptsCapture do
    def stream_text(_model, _messages, opts \\ []) do
      send(self(), {:tool_loop_stream_opts, opts})

      {:ok,
       %ReqLLM.StreamResponse{
         stream: [
           ReqLLM.StreamChunk.text("done"),
           ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
         ],
         metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
         cancel: fn -> :ok end,
         model: "openai:gpt-4o",
         context: ReqLLM.Context.new([])
       }}
    end
  end

  defmodule FakeReqLLMToolCallThenText do
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      if count == 0 do
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.tool_call("echo_tool", %{"input" => %{"message" => "x"}}, %{
               id: "call_1",
               index: 0
             }),
             ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "anthropic:claude-opus-4-6",
           context: ReqLLM.Context.new([])
         }}
      else
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.text("done"),
             ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "anthropic:claude-opus-4-6",
           context: ReqLLM.Context.new([])
         }}
      end
    end
  end

  defmodule FakeReqLLMAnthropicEmptyText do
    def stream_text(_model, _messages, _opts \\ []) do
      {:ok,
       %ReqLLM.StreamResponse{
         stream: [
           ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
         ],
         metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
         cancel: fn -> :ok end,
         model: "anthropic:claude-opus-4-6",
         context: ReqLLM.Context.new([])
       }}
    end
  end

  defmodule FakeReqLLMAlwaysSameToolCall do
    @moduledoc "Always returns the same tool_call id and never a final message."
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      {:ok,
       %ReqLLM.StreamResponse{
         stream: [
           ReqLLM.StreamChunk.tool_call("echo_tool", %{"input" => %{"message" => "again"}}, %{
             id: "call_1",
             index: 0
           }),
           ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
         ],
         metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
         cancel: fn -> :ok end,
         model: "openai:gpt-4o",
         context: ReqLLM.Context.new([])
       }}
    end
  end

  defmodule FakeReqLLMCallsRaisingTool do
    @moduledoc "Calls a tool that raises, then returns a final message."
    def stream_text(_model, _messages, _opts \\ []) do
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      if count == 0 do
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.tool_call("boom", %{}, %{id: "call_boom", index: 0}),
             ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      else
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.text("done"),
             ReqLLM.StreamChunk.meta(%{finish_reason: :stop})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: "openai:gpt-4o",
           context: ReqLLM.Context.new([])
         }}
      end
    end
  end

  test "run/2 returns {:error, reason} when req_llm.stream_text fails" do
    messages = [Context.user("hello")]

    assert {:error, :stream_failed} =
             ToolLoop.run(messages,
               actions: [{TestResource, :*}],
               model: "openai:gpt-4o",
               req_llm: FakeReqLLMStreamError
             )
  end

  test "stream/2 emits error event and done result when req_llm.stream_text fails" do
    messages = [Context.user("hello")]

    events =
      ToolLoop.stream(messages,
        actions: [{TestResource, :*}],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMStreamError
      )
      |> Enum.to_list()

    assert Enum.any?(events, &match?({:error, :stream_failed}, &1))
    assert match?({:done, %ToolLoop.Result{}}, List.last(events))
  end

  test "stream/2 does not crash on invalid tool argument JSON and returns tool error" do
    Process.delete({FakeReqLLMMalformedToolArguments, :call_count})
    messages = [Context.user("trigger tool")]

    events =
      ToolLoop.stream(messages,
        actions: [{TestResource, :*}],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMMalformedToolArguments
      )
      |> Enum.to_list()

    assert Enum.any?(events, fn
             {:tool_result, %{result: {:error, content}}} ->
               is_binary(content) && content =~ "Invalid tool arguments JSON"

             _ ->
               false
           end)

    assert match?({:done, %ToolLoop.Result{}}, List.last(events))
  end

  test "stream/2 prefers chunk call_id when classified tool call id is missing" do
    Process.delete({FakeReqLLMCallIdOnly, :call_count})
    messages = [Context.user("trigger tool")]

    events =
      ToolLoop.stream(messages,
        actions: [{TestResource, :*}],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMCallIdOnly
      )
      |> Enum.to_list()

    assert Enum.any?(events, fn
             {:tool_call, %{id: "call_from_chunk", name: "echo_tool"}} -> true
             _ -> false
           end)

    assert Enum.any?(events, fn
             {:tool_result, %{id: "call_from_chunk", result: {:ok, _content, _raw}}} -> true
             _ -> false
           end)

    assert match?({:done, %ToolLoop.Result{final_text: "done"}}, List.last(events))
  end

  test "run/2 keeps sequential tool-call assistant turns separate" do
    Process.delete({FakeReqLLMSequentialToolCalls, :call_count})
    messages = [Context.user("trigger tools")]

    assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
             ToolLoop.run(messages,
               actions: [{TestResource, :*}],
               model: "openai:gpt-4o",
               req_llm: FakeReqLLMSequentialToolCalls
             )

    assistant_tool_turns =
      Enum.filter(final_messages, &tool_call?/1)

    assert length(assistant_tool_turns) == 2

    assert Enum.map(assistant_tool_turns, fn message ->
             Enum.map(message.tool_calls, & &1.id)
           end) == [["call_1"], ["call_2"]]

    tool_result_turns =
      Enum.filter(final_messages, fn message ->
        message.role == :tool
      end)

    assert Enum.map(tool_result_turns, & &1.tool_call_id) == ["call_1", "call_2"]
  end

  test "stream/2 does not re-execute already processed tool_call ids" do
    Process.delete({FakeReqLLMRepeatedToolCalls, :call_count})
    messages = [Context.user("trigger tools")]

    events =
      ToolLoop.stream(messages,
        actions: [{TestResource, :*}],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMRepeatedToolCalls
      )
      |> Enum.to_list()

    tool_result_ids =
      events
      |> Enum.flat_map(fn
        {:tool_result, %{id: id}} -> [id]
        _ -> []
      end)

    assert tool_result_ids == ["call_1", "call_2"]
    assert match?({:done, %ToolLoop.Result{final_text: "done"}}, List.last(events))
  end

  test "run/2 terminates instead of looping when the model only replays a processed tool_call id" do
    Process.delete({FakeReqLLMAlwaysSameToolCall, :call_count})
    messages = [Context.user("trigger tool")]

    # The first iteration processes call_1; the model then replays the same
    # (now-processed) id every time, which filters to an empty tool-call list.
    # If that were not terminal the loop would re-send an identical request up to
    # the iteration budget (and forever under `max_iterations: :infinity`).
    assert {:ok, %ToolLoop.Result{}} =
             ToolLoop.run(messages,
               actions: [{TestResource, :*}],
               model: "openai:gpt-4o",
               max_iterations: 5,
               req_llm: FakeReqLLMAlwaysSameToolCall
             )

    assert Process.get({FakeReqLLMAlwaysSameToolCall, :call_count}) <= 2
  end

  test "run/2 surfaces summed token usage across iterations on Result.usage" do
    Process.delete({FakeReqLLMUsageReporter, :call_count})
    messages = [Context.user("hi")]

    assert {:ok, %ToolLoop.Result{usage: usage}} =
             ToolLoop.run(messages,
               actions: [{TestResource, :*}],
               model: "openai:gpt-4o",
               req_llm: FakeReqLLMUsageReporter
             )

    assert usage.input_tokens == 230
    assert usage.output_tokens == 60
    assert_in_delta usage.total_cost, 0.12, 0.0001
  end

  test "stream/2 surfaces summed token usage across iterations on Result.usage" do
    Process.delete({FakeReqLLMUsageReporter, :call_count})
    messages = [Context.user("hi")]

    {:done, %ToolLoop.Result{usage: usage}} =
      messages
      |> ToolLoop.stream(
        actions: [{TestResource, :*}],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMUsageReporter
      )
      |> Enum.to_list()
      |> List.last()

    assert usage.input_tokens == 230
    assert usage.output_tokens == 60
    assert_in_delta usage.total_cost, 0.12, 0.0001
  end

  test "run/2 returns empty usage map when provider reports nothing" do
    Process.delete({FakeReqLLMStreamOptsCapture, :call_count})
    messages = [Context.user("hello")]

    assert {:ok, %ToolLoop.Result{usage: %{}}} =
             ToolLoop.run(messages,
               actions: [{TestResource, :*}],
               model: "openai:gpt-4o",
               req_llm: FakeReqLLMStreamOptsCapture
             )
  end

  test "run/2 executes extra tools without AshAi-discovered tools" do
    Process.delete({FakeReqLLMExtraTool, :call_count})
    messages = [Context.user("trigger extra tool")]

    assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
             ToolLoop.run(messages,
               tools: false,
               extra_tools: [plain_extra_tool()],
               model: "openai:gpt-4o",
               req_llm: FakeReqLLMExtraTool
             )

    tool_message = Enum.find(final_messages, &(&1.role == :tool))
    assert tool_message.tool_call_id == "call_extra"
    assert ReqLLM.ToolResult.output_from_message(tool_message) == %{"echo" => "hello"}
  end

  describe "queued_messages" do
    setup do
      Process.delete({FakeReqLLMRequestMessagesCapture, :call_count})
      test = self()

      queued = fn ->
        send(test, :asked_for_queued)

        if Process.put(:queued_given, true),
          do: [],
          else: [Context.user("Also, it's raining.")]
      end

      opts = [
        tools: false,
        extra_tools: [plain_extra_tool()],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMRequestMessagesCapture,
        queued_messages: queued
      ]

      Process.delete(:queued_given)
      %{opts: opts}
    end

    test "what's queued joins the conversation after a tool round, before the next request",
         %{opts: opts} do
      events = [Context.user("Say hello.")] |> ToolLoop.stream(opts) |> Enum.to_list()

      assert_receive {:tool_loop_request_messages, _first}
      assert_receive {:tool_loop_request_messages, second}
      assert [%{role: :tool}, %{role: :user} = queued] = Enum.take(second, -2)
      assert content_text(queued) == "Also, it's raining."

      # Emitted like every message the loop adds, and kept in the result.
      assert Enum.any?(events, &match?({:message, %{role: :user}}, &1))
      assert {:done, %ToolLoop.Result{messages: messages}} = List.last(events)
      assert Enum.any?(messages, &(&1 == queued))

      # Asked once: after the tool round, not once the model has answered.
      assert_received :asked_for_queued
      refute_received :asked_for_queued
    end
  end

  describe "system_prompt" do
    setup do
      Process.delete({FakeReqLLMRequestMessagesCapture, :call_count})

      opts = [
        tools: false,
        extra_tools: [plain_extra_tool()],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMRequestMessagesCapture,
        actor: %{id: "actor-1"},
        system_prompt: fn opts -> "You are Grieg, acting for #{opts.actor.id}." end
      ]

      %{opts: opts, messages: [Context.user("Say hello.")]}
    end

    test "run/2 sends it ahead of the messages on every request", %{
      opts: opts,
      messages: messages
    } do
      assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               ToolLoop.run(messages, opts)

      assert_system_prompt_on_every_request("You are Grieg, acting for actor-1.")
      refute Enum.any?(final_messages, &(&1.role == :system))
      assert hd(final_messages) == hd(messages)
    end

    test "stream/2 sends it ahead of the messages on every request", %{
      opts: opts,
      messages: messages
    } do
      events = messages |> ToolLoop.stream(opts) |> Enum.to_list()

      assert {:done, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               List.last(events)

      assert_system_prompt_on_every_request("You are Grieg, acting for actor-1.")
      refute Enum.any?(final_messages, &(&1.role == :system))
      assert hd(final_messages) == hd(messages)
    end

    test "is not duplicated when continuing from the result messages", %{
      opts: opts,
      messages: messages
    } do
      assert {:ok, %ToolLoop.Result{messages: final_messages}} = ToolLoop.run(messages, opts)
      flush_request_messages()

      Process.delete({FakeReqLLMRequestMessagesCapture, :call_count})
      assert {:ok, _} = ToolLoop.run(final_messages ++ [Context.user("Again.")], opts)

      # The fake replays the already-processed `call_extra`, so this run ends after one request.
      assert_system_prompt_on_every_request("You are Grieg, acting for actor-1.", 1)
    end

    test "sends no system message when set to :none", %{opts: opts, messages: messages} do
      assert {:ok, _} = ToolLoop.run(messages, Keyword.put(opts, :system_prompt, :none))

      assert_received {:tool_loop_request_messages, request_messages}
      refute Enum.any?(request_messages, &(&1.role == :system))
    end
  end

  test "run/2 does not leak raw tool exception text into the conversation" do
    Process.delete({FakeReqLLMCallsRaisingTool, :call_count})
    messages = [Context.user("trigger boom")]

    assert {:ok, %ToolLoop.Result{messages: final_messages}} =
             ToolLoop.run(messages,
               tools: false,
               extra_tools: [raising_extra_tool()],
               model: "openai:gpt-4o",
               max_iterations: 3,
               req_llm: FakeReqLLMCallsRaisingTool
             )

    tool_message = Enum.find(final_messages, &(&1.role == :tool))

    content =
      tool_message.content
      |> List.wrap()
      |> Enum.map_join(" ", fn
        %{text: text} when is_binary(text) -> text
        part -> inspect(part)
      end)

    # The raw exception (schema, columns, SQL) must not reach the conversation;
    # it is rendered through the same safe formatter as other tool errors.
    refute content =~ "password_hash"
    refute content =~ "internal"
    assert content =~ "unexpected error occurred"
  end

  test "stream/2 emits tool events for extra tools" do
    Process.delete({FakeReqLLMExtraTool, :call_count})
    messages = [Context.user("trigger extra tool")]

    events =
      ToolLoop.stream(messages,
        tools: false,
        extra_tools: [plain_extra_tool()],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMExtraTool
      )
      |> Enum.to_list()

    assert Enum.any?(events, fn
             {:tool_call, %{id: "call_extra", name: "plain_extra_tool"}} -> true
             _ -> false
           end)

    assert Enum.any?(events, fn
             {:tool_result,
              %{id: "call_extra", result: {:ok, %{"echo" => "hello"}, %{"echo" => "hello"}}}} ->
               true

             _ ->
               false
           end)
  end

  test "run/2 forwards req_llm_opts to ReqLLM.stream_text/3" do
    messages = [Context.user("capture opts")]

    assert {:ok, %ToolLoop.Result{final_text: "done"}} =
             ToolLoop.run(messages,
               tools: false,
               extra_tools: [plain_extra_tool()],
               model: "openai:gpt-4o",
               req_llm: FakeReqLLMStreamOptsCapture,
               req_llm_opts: [trace_id: "from_tool_loop", temperature: 0.2]
             )

    assert_receive {:tool_loop_stream_opts, opts}
    assert Keyword.get(opts, :trace_id) == "from_tool_loop"
    assert Keyword.get(opts, :temperature) == 0.2
    assert Enum.map(Keyword.fetch!(opts, :tools), & &1.name) == ["plain_extra_tool"]
  end

  test "duplicate tool names fail before the tool loop starts" do
    messages = [Context.user("duplicate tools")]

    assert_raise ArgumentError, ~r/Duplicate tool names: echo_tool/, fn ->
      ToolLoop.run(messages,
        actions: [{TestResource, :*}],
        model: "openai:gpt-4o",
        req_llm: FakeReqLLMStreamError,
        extra_tools: [duplicate_name_extra_tool()]
      )
    end
  end

  test "run/2 keeps assistant text in its own tool-call turn" do
    Process.delete({FakeReqLLMToolCallsWithInterleavedText, :call_count})
    messages = [Context.user("trigger tools")]

    assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
             ToolLoop.run(messages,
               actions: [{TestResource, :*}],
               model: "openai:gpt-4o",
               req_llm: FakeReqLLMToolCallsWithInterleavedText
             )

    assistant_tool_turns = Enum.filter(final_messages, &tool_call?/1)

    assert length(assistant_tool_turns) == 2

    assistant_text =
      assistant_tool_turns
      |> hd()
      |> Map.get(:content, [])
      |> Enum.map_join(fn
        %{type: :text, text: text} when is_binary(text) -> text
        _ -> ""
      end)

    assert assistant_text =~ "First tool pass."
    refute assistant_text =~ "Second tool pass."
    assert [%{text: "Second tool pass."}] = List.last(assistant_tool_turns).content

    assert Enum.map(assistant_tool_turns, fn message ->
             Enum.map(message.tool_calls, & &1.id)
           end) == [["call_1"], ["call_2"]]
  end

  describe "final answer handling" do
    test "run/2 with Anthropic model appends the final answer when no tools are called" do
      messages = [Context.user("hello")]

      assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               ToolLoop.run(messages,
                 tools: false,
                 model: "anthropic:claude-opus-4-6",
                 req_llm: FakeReqLLMStreamOptsCapture
               )

      assert [_user, %{role: :assistant, tool_calls: nil}] = final_messages
    end

    test "run/2 with Anthropic model ends with the final answer after its tool results" do
      Process.delete({FakeReqLLMToolCallThenText, :call_count})
      messages = [Context.user("trigger tool")]

      assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               ToolLoop.run(messages,
                 actions: [{TestResource, :*}],
                 model: "anthropic:claude-opus-4-6",
                 req_llm: FakeReqLLMToolCallThenText
               )

      assert [%{role: :tool}, %{role: :assistant, tool_calls: nil}] =
               Enum.take(final_messages, -2)

      assistant_tool_turns = Enum.filter(final_messages, &tool_call?/1)

      assert length(assistant_tool_turns) == 1
    end

    test "stream/2 with Anthropic model appends the final answer when no tools are called" do
      messages = [Context.user("hello")]

      events =
        ToolLoop.stream(messages,
          tools: false,
          model: "anthropic:claude-opus-4-6",
          req_llm: FakeReqLLMStreamOptsCapture
        )
        |> Enum.to_list()

      assert {:done, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               List.last(events)

      assert [_user, %{role: :assistant, tool_calls: nil}] = final_messages
    end

    test "stream/2 with Anthropic model ends with the final answer after its tool results" do
      Process.delete({FakeReqLLMToolCallThenText, :call_count})
      messages = [Context.user("trigger tool")]

      events =
        ToolLoop.stream(messages,
          actions: [{TestResource, :*}],
          model: "anthropic:claude-opus-4-6",
          req_llm: FakeReqLLMToolCallThenText
        )
        |> Enum.to_list()

      assert Enum.any?(events, &match?({:tool_call, %{id: "call_1"}}, &1))
      assert Enum.any?(events, &match?({:tool_result, %{id: "call_1"}}, &1))

      assert {:done, %ToolLoop.Result{messages: final_messages}} = List.last(events)

      assert [%{role: :tool}, %{role: :assistant, tool_calls: nil}] =
               Enum.take(final_messages, -2)
    end

    test "run/2 with OpenAI model still appends trailing assistant message" do
      messages = [Context.user("hello")]

      assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               ToolLoop.run(messages,
                 tools: false,
                 model: "openai:gpt-4o",
                 req_llm: FakeReqLLMStreamOptsCapture
               )

      last = List.last(final_messages)
      assert last.role == :assistant

      assistant_text =
        last
        |> Map.get(:content, [])
        |> Enum.map_join(fn
          %{type: :text, text: text} when is_binary(text) -> text
          _ -> ""
        end)

      assert assistant_text =~ "done"
    end

    test "run/2 with Anthropic model and empty final text returns messages unchanged" do
      messages = [Context.user("hello")]

      assert {:ok, %ToolLoop.Result{final_text: "", messages: ^messages}} =
               ToolLoop.run(messages,
                 tools: false,
                 model: "anthropic:claude-opus-4-6",
                 req_llm: FakeReqLLMAnthropicEmptyText
               )
    end

    test "run/2 with Anthropic model across sequential tool-call rounds answers each call before the final answer" do
      Process.delete({FakeReqLLMSequentialToolCalls, :call_count})
      messages = [Context.user("trigger tools")]

      assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               ToolLoop.run(messages,
                 actions: [{TestResource, :*}],
                 model: "anthropic:claude-opus-4-6",
                 req_llm: FakeReqLLMSequentialToolCalls
               )

      assert [%{role: :tool}, %{role: :assistant, tool_calls: nil}] =
               Enum.take(final_messages, -2)

      assert_tool_results_after_tool_calls(final_messages)
    end

    test "run/2 with Anthropic model and interleaved assistant text + tool_calls answers each call before the final answer" do
      Process.delete({FakeReqLLMToolCallsWithInterleavedText, :call_count})
      messages = [Context.user("trigger tools")]

      assert {:ok, %ToolLoop.Result{final_text: "done", messages: final_messages}} =
               ToolLoop.run(messages,
                 actions: [{TestResource, :*}],
                 model: "anthropic:claude-opus-4-6",
                 req_llm: FakeReqLLMToolCallsWithInterleavedText
               )

      assert [%{role: :tool}, %{role: :assistant, tool_calls: nil}] =
               Enum.take(final_messages, -2)

      assistant_tool_turns = Enum.filter(final_messages, &tool_call?/1)

      assert length(assistant_tool_turns) == 2

      assistant_text =
        assistant_tool_turns
        |> hd()
        |> Map.get(:content, [])
        |> Enum.map_join(fn
          %{type: :text, text: text} when is_binary(text) -> text
          _ -> ""
        end)

      assert assistant_text =~ "First tool pass."
      refute assistant_text =~ "Second tool pass."
      assert [%{text: "Second tool pass."}] = List.last(assistant_tool_turns).content

      assert_tool_results_after_tool_calls(final_messages)
    end
  end

  defp assert_tool_results_after_tool_calls(messages) do
    messages
    |> Enum.with_index()
    |> Enum.each(fn {message, idx} ->
      if tool_call?(message) do
        next = Enum.at(messages, idx + 1)

        assert next && next.role == :tool,
               "assistant message with tool_calls at index #{idx} must be followed by a tool_result, got: #{inspect(next)}"
      end
    end)
  end

  defp raising_extra_tool do
    ReqLLM.Tool.new!(
      name: "boom",
      description: "Raises with sensitive internal text",
      parameter_schema: [],
      callback: fn _arguments ->
        raise ~s|column "password_hash" does not exist. query: SELECT ... FROM "internal"."users"|
      end
    )
  end

  defp content_text(%{content: content}),
    do: content |> List.wrap() |> Enum.map_join(&Map.get(&1, :text, ""))

  defp plain_extra_tool do
    ReqLLM.Tool.new!(
      name: "plain_extra_tool",
      description: "Plain extra tool",
      parameter_schema: [
        message: [type: :string, required: true]
      ],
      callback: fn arguments ->
        message = arguments[:message] || arguments["message"]
        {:ok, %{"echo" => message}}
      end
    )
  end

  defp duplicate_name_extra_tool do
    ReqLLM.Tool.new!(
      name: "echo_tool",
      description: "Conflicts with AshAi tool",
      callback: fn _args -> {:ok, "duplicate"} end
    )
  end

  defp assert_system_prompt_on_every_request(system_prompt, request_count \\ 2) do
    requests = flush_request_messages()
    assert length(requests) == request_count

    for request_messages <- requests do
      assert [%{role: :system} = system | rest] = request_messages
      assert system == Context.system(system_prompt)
      refute Enum.any?(rest, &(&1.role == :system))
    end
  end

  defp flush_request_messages(acc \\ []) do
    receive do
      {:tool_loop_request_messages, messages} -> flush_request_messages([messages | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  defp tool_call?(%{role: :assistant, tool_calls: tool_calls}) do
    List.wrap(tool_calls) != []
  end

  defp tool_call?(_message), do: false
end
