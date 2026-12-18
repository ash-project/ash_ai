# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAi.Actions.PromptTest do
  @moduledoc """
  Tests for the ReqLLM-based prompt action implementation.

  This test suite validates:
  - String model specifications
  - Various prompt formats (string, tuple, ReqLLM.Context, list, function)
  - Content part normalization
  - Backward compatibility with legacy formats
  """
  use ExUnit.Case, async: true
  alias __MODULE__.{TestDomain, TestResource}

  defp content_contains?(content, substring) when is_binary(content) do
    content =~ substring
  end

  defp content_contains?(content, substring) when is_list(content) do
    Enum.any?(content, fn
      %ReqLLM.Message.ContentPart{type: :text, text: text} -> text =~ substring
      _ -> false
    end)
  end

  defmodule FakeReqLLM do
    @moduledoc "Fake ReqLLM module for testing"

    def generate_object(model, context, _schema, _opts \\ []) do
      send(self(), {:generate_object_called, model, context})

      {:ok, %{object: %{"result" => "test_result"}}}
    end
  end

  defmodule FakeReqLLMWithOptsCapture do
    @moduledoc "Fake ReqLLM that captures model/context/opts"

    def generate_object(model, context, _schema, opts \\ []) do
      send(self(), {:generate_object_with_opts_called, model, context, opts})
      {:ok, %{object: %{"result" => "test_result"}}}
    end
  end

  defmodule FakeReqLLMWithSentiment do
    @moduledoc "Fake ReqLLM that returns sentiment data"

    def generate_object(_model, context, _schema, _opts \\ []) do
      send(self(), {:sentiment_called, context})

      {:ok,
       %{
         object: %{
           "result" => %{
             "sentiment" => "positive",
             "confidence" => 0.95,
             "keywords" => ["great", "excellent"]
           }
         }
       }}
    end
  end

  defmodule FakeReqLLMWithOcr do
    @moduledoc "Fake ReqLLM that returns OCR data"

    def generate_object(_model, context, _schema, _opts \\ []) do
      send(self(), {:ocr_called, context})

      {:ok,
       %{
         object: %{
           "result" => %{
             "image_text" => "Hello World"
           }
         }
       }}
    end
  end

  defmodule FakeReqLLMError do
    @moduledoc "Fake ReqLLM that returns an error"

    def generate_object(_model, _context, _schema, _opts \\ []) do
      {:error, "API error: rate limited"}
    end
  end

  defmodule FakeReqLLMWithMapSchema do
    @moduledoc "Fake ReqLLM that captures schema used for :map outputs"

    def generate_object(_model, _context, schema, _opts \\ []) do
      send(self(), {:map_schema, schema})
      {:ok, %{object: %{"result" => %{"foo" => "bar", "nested" => %{"n" => 1}}}}}
    end
  end

  defmodule FakeReqLLMWithConstrainedMapSchema do
    @moduledoc "Fake ReqLLM that captures schema used for constrained :map outputs"

    def generate_object(_model, _context, schema, _opts \\ []) do
      send(self(), {:constrained_map_schema, schema})
      {:ok, %{object: %{"result" => %{"label" => "positive", "score" => 7}}}}
    end
  end

  defmodule FakeReqLLMWithDynamicSchema do
    @moduledoc "Fake ReqLLM that captures the schema and answers with a fixed object"

    def generate_object(_model, _context, schema, _opts \\ []) do
      send(self(), {:dynamic_schema, schema})
      {:ok, %{object: %{"result" => %{"title" => "Hello", "tags" => ["a"]}}}}
    end
  end

  defmodule FakeReqLLMWithoutObject do
    @moduledoc "Fake ReqLLM that returns no structured output, as on a refusal"

    def generate_object(_model, _context, _schema, _opts \\ []) do
      {:ok,
       %{
         object: nil,
         finish_reason: :content_filter,
         provider_meta: %{"stop_details" => %{"category" => "reasoning_extraction"}}
       }}
    end
  end

  defmodule FakeReqLLMWithNullSchema do
    @moduledoc "Fake ReqLLM that captures schema used for nil outputs"

    def generate_object(_model, _context, schema, _opts \\ []) do
      send(self(), {:null_schema, schema})
      {:ok, %{object: %{"result" => nil}}}
    end
  end

  defmodule FakeReqLLMToolLoopInfiniteToolCalls do
    @moduledoc "Fake ReqLLM that always requests a tool call while streaming"

    def stream_text(_model, _messages, _opts \\ []) do
      {:ok,
       %ReqLLM.StreamResponse{
         stream: [
           ReqLLM.StreamChunk.tool_call("read_test_resources", %{}),
           ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
         ],
         metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
         cancel: fn -> :ok end,
         model: "openai:gpt-4o",
         context: ReqLLM.Context.new([])
       }}
    end

    def generate_object(_model, _context, _schema, _opts \\ []) do
      {:ok, %{object: %{"result" => "should_not_reach_generate_object"}}}
    end
  end

  defmodule FakeReqLLMToolLoopWithOptsCapture do
    @moduledoc "Fake ReqLLM that captures tool loop opts and then returns a final object"

    def stream_text(model, messages, opts \\ []) do
      send(self(), {:prompt_tool_loop_stream_called, model, messages, opts})
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      if count == 0 do
        {:ok,
         %ReqLLM.StreamResponse{
           stream: [
             ReqLLM.StreamChunk.tool_call(
               "prompt_extra_tool",
               %{"message" => "from extra tool"},
               %{
                 id: "call_prompt_extra",
                 index: 0
               }
             ),
             ReqLLM.StreamChunk.meta(%{finish_reason: :tool_calls})
           ],
           metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
           cancel: fn -> :ok end,
           model: model,
           context: ReqLLM.Context.new(messages)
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
           model: model,
           context: ReqLLM.Context.new(messages)
         }}
      end
    end

    def generate_object(model, context, _schema, opts \\ []) do
      send(self(), {:prompt_generate_object_with_opts_called, model, context, opts})
      {:ok, %{object: %{"result" => "tool_loop_result"}}}
    end
  end

  defmodule FakeReqLLMSchemaInLoop do
    @moduledoc "Fake ReqLLM that calls a tool, then answers with the result as its last message"

    def stream_text(model, messages, opts \\ []) do
      send(self(), {:schema_in_loop_stream_called, opts})
      count = Process.get({__MODULE__, :call_count}, 0)
      Process.put({__MODULE__, :call_count}, count + 1)

      chunk =
        if count == 0,
          do:
            ReqLLM.StreamChunk.tool_call("prompt_extra_tool", %{"message" => "look"}, %{
              id: "call_look",
              index: 0
            }),
          else: ReqLLM.StreamChunk.text(~s({"result":"from the loop"}))

      finish = if count == 0, do: :tool_calls, else: :stop

      {:ok,
       %ReqLLM.StreamResponse{
         stream: [chunk, ReqLLM.StreamChunk.meta(%{finish_reason: finish})],
         metadata_handle: AshAi.Test.StreamHelpers.metadata_handle(),
         cancel: fn -> :ok end,
         model: model,
         context: ReqLLM.Context.new(messages)
       }}
    end

    def generate_object(_model, _context, _schema, _opts \\ []) do
      send(self(), :schema_in_loop_generate_object_called)
      {:ok, %{object: %{"result" => "from generate_object"}}}
    end
  end

  defmodule Sentiment do
    use Ash.Resource, data_layer: :embedded

    attributes do
      attribute :sentiment, :string, public?: true
      attribute :confidence, :float, public?: true
      attribute :keywords, {:array, :string}, public?: true
    end

    actions do
      default_accept([:*])
      defaults([:create, :read])
    end
  end

  defmodule OcrResult do
    @moduledoc false
    use Ash.Type.NewType,
      subtype_of: :map,
      constraints: [
        fields: [
          image_text: [
            type: :string,
            allow_nil?: false,
            description: "The extracted text from the image"
          ]
        ]
      ]
  end

  defmodule Unembeddable do
    @moduledoc "A type whose values cannot be dumped to their embedded form"
    use Ash.Type

    @impl true
    def storage_type(_), do: :string

    @impl true
    def cast_input(value, _), do: {:ok, value}

    @impl true
    def cast_stored(value, _), do: {:ok, value}

    @impl true
    def dump_to_native(value, _), do: {:ok, value}

    @impl true
    def dump_to_embedded(_value, _), do: {:error, message: "cannot be embedded"}
  end

  defmodule TestResource do
    use Ash.Resource,
      domain: TestDomain,
      data_layer: Ash.DataLayer.Ets,
      extensions: [AshAi]

    ets do
      private?(true)
    end

    attributes do
      uuid_v7_primary_key(:id, writable?: true)
      attribute(:name, :string, public?: true)
    end

    actions do
      default_accept([:*])
      defaults([:create, :read, :update, :destroy])

      action :analyze_sentiment, Sentiment do
        description("Analyze the sentiment of a given text")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: {"You are a sentiment analyzer", "Analyze: <%= @input.arguments.text %>"},
              req_llm: FakeReqLLMWithSentiment
            )
      end

      action :analyze_with_string_prompt, :string do
        description("Test legacy string prompt")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Process this text: <%= @input.arguments.text %>",
              req_llm: FakeReqLLM
            )
      end

      action :analyze_with_transform_flow, :string do
        description("Test ReqLLM-native flow customization")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Process this text: <%= @input.arguments.text %>",
              req_llm: FakeReqLLMWithOptsCapture,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | model: "openai:gpt-4o-mini",
                    req_llm_opts:
                      Keyword.put(flow_state.req_llm_opts, :trace_id, "from_transform_flow"),
                    messages:
                      flow_state.messages ++ [ReqLLM.Context.user("transform_flow_marker")]
                }
              end
            )
      end

      action :analyze_with_transform_flow_extra_tool, :string do
        description("Test transform_flow with extra_tools and req_llm_opts")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              req_llm: FakeReqLLMToolLoopWithOptsCapture,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()],
                    req_llm_opts:
                      Keyword.put(
                        flow_state.req_llm_opts,
                        :trace_id,
                        "from_transform_flow_tool_loop"
                      )
                }
              end
            )
      end

      action :analyze_with_schema_in_loop, :string do
        description("Test the result's format on every loop request, by default")
        argument(:text, :string, allow_nil?: false)

        run prompt("anthropic:claude-sonnet-4-5",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              req_llm: FakeReqLLMSchemaInLoop,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()]
                }
              end
            )
      end

      action :analyze_schema_in_loop_off, :string do
        description("Test opting out of schema_in_loop")
        argument(:text, :string, allow_nil?: false)

        run prompt("anthropic:claude-sonnet-4-5",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              schema_in_loop: false,
              req_llm: FakeReqLLMSchemaInLoop,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()]
                }
              end
            )
      end

      action :analyze_schema_in_loop_prose, :string do
        description("Test schema_in_loop when the loop ends in prose")
        argument(:text, :string, allow_nil?: false)

        run prompt("anthropic:claude-sonnet-4-5",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              req_llm: FakeReqLLMToolLoopWithOptsCapture,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()]
                }
              end
            )
      end

      action :analyze_schema_in_loop_openai_json_schema, :string do
        description("Test schema_in_loop on an OpenAI model with JSON Schema support")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-5",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              req_llm: FakeReqLLMSchemaInLoop,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()]
                }
              end
            )
      end

      action :analyze_schema_in_loop_openai, :string do
        description("Test schema_in_loop on a model without JSON Schema support")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              req_llm: FakeReqLLMToolLoopWithOptsCapture,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()]
                }
              end
            )
      end

      action :analyze_with_denied_tool, :string do
        description("Test refusing a tool call with approve_tool_call")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              req_llm: FakeReqLLMToolLoopWithOptsCapture,
              approve_tool_call: fn %{name: "prompt_extra_tool"}, _context ->
                {:deny, "Not for this action."}
              end,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()]
                }
              end
            )
      end

      action :analyze_with_anthropic_tool_loop, :string do
        description("Test a tool loop followed by structured output on Anthropic")
        argument(:text, :string, allow_nil?: false)

        run prompt("anthropic:claude-sonnet-4-5",
              prompt: "Use the extra tool for: <%= @input.arguments.text %>",
              tools: [],
              req_llm: FakeReqLLMToolLoopWithOptsCapture,
              transform_flow: fn flow_state, _context ->
                %{
                  flow_state
                  | extra_tools:
                      flow_state.extra_tools ++ [AshAi.Actions.PromptTest.prompt_extra_tool()]
                }
              end
            )
      end

      action :analyze_with_default_prompt, :string do
        description("Test the default prompt template")
        argument(:text, :string, allow_nil?: false)
        argument(:avoid, :string)

        run prompt("openai:gpt-4o", req_llm: FakeReqLLM)
      end

      action :analyze_unembeddable_with_default_prompt, :string do
        description("Test the default prompt template with an unembeddable argument")
        argument(:payload, Unembeddable, allow_nil?: false)

        run prompt("openai:gpt-4o", req_llm: FakeReqLLM)
      end

      action :analyze_with_function_prompt, :string do
        description("Test function-based prompt")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: fn input, _context ->
                {"You are a text processor", "Process: #{input.arguments.text}"}
              end,
              req_llm: FakeReqLLM
            )
      end

      action :analyze_with_messages_list, :string do
        description("Test message list prompt")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: [
                %{role: "system", content: "You are a helpful assistant"},
                %{role: "user", content: "Process: <%= @input.arguments.text %>"}
              ],
              req_llm: FakeReqLLM
            )
      end

      action :analyze_with_function_user_content, :string do
        description("Function prompt whose message content is built from user input")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: fn input, _context ->
                [%{role: "user", content: input.arguments.text}]
              end,
              req_llm: FakeReqLLM
            )
      end

      action :analyze_with_reqllm_context, :string do
        description("Test ReqLLM.Context prompt")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: fn input, _context ->
                ReqLLM.Context.new([
                  ReqLLM.Context.system("You are a helpful assistant"),
                  ReqLLM.Context.user("Process: #{input.arguments.text}")
                ])
              end,
              req_llm: FakeReqLLM
            )
      end

      action :ocr_with_context_api, OcrResult do
        description("OCR using ReqLLM.Context API")
        argument(:image_url, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: fn input, _context ->
                ReqLLM.Context.new([
                  ReqLLM.Context.system("You are an OCR expert"),
                  ReqLLM.Context.user([
                    ReqLLM.Message.ContentPart.text("Extract text from this image"),
                    ReqLLM.Message.ContentPart.image_url(input.arguments.image_url)
                  ])
                ])
              end,
              req_llm: FakeReqLLMWithOcr
            )
      end

      action :test_error_handling, :string do
        description("Test error handling")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Analyze: <%= @input.arguments.text %>",
              req_llm: FakeReqLLMError
            )
      end

      action :analyze_with_map_return, :map do
        description("Test unconstrained map return handling")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Return a map for: <%= @input.arguments.text %>",
              req_llm: FakeReqLLMWithMapSchema
            )
      end

      action :extract_term, :term do
        argument(:fields, {:array, :string}, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: fn input, _context ->
                %{
                  type: :object,
                  properties: Map.new(input.arguments.fields, &{&1, %{type: :string}}),
                  required: input.arguments.fields
                }
              end
            )
      end

      action :extract_map_static, :map do
        allow_nil? true

        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: %{
                "type" => "object",
                "properties" => %{"title" => %{"type" => "string"}}
              }
            )
      end

      action :extract_wrapped_term, AshAi.Actions.Result do
        constraints of: :term

        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: fn _input -> {:ok, %{"type" => "object"}} end
            )
      end

      action :extract_schema_error, :term do
        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: fn _input, _context -> {:error, "no schema for you"} end
            )
      end

      action :extract_invalid_schema, :term do
        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: fn _input, _context -> "not a schema" end
            )
      end

      action :extract_string_with_schema, :string do
        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: %{"type" => "string"}
            )
      end

      action :extract_constrained_map_with_schema, :map do
        constraints fields: [title: [type: :string]]

        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: %{"type" => "object"}
            )
      end

      action :extract_string_with_cast, :string do
        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: %{"type" => "object"},
              cast_response: fn response -> response["title"] end
            )
      end

      action :extract_constrained_map_with_cast, :map do
        argument(:prefix, :string, allow_nil?: false)

        constraints fields: [
                      title: [type: :string, allow_nil?: false],
                      tag_count: [type: :integer, allow_nil?: false]
                    ]

        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: fn _input, _context -> %{"type" => "object"} end,
              cast_response: fn response, input, _context ->
                {:ok,
                 %{
                   "title" => input.arguments.prefix <> response["title"],
                   "tag_count" => length(response["tags"])
                 }}
              end
            )
      end

      action :extract_cast_error, :string do
        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: %{"type" => "object"},
              cast_response: fn _response, _input -> {:error, "could not cast"} end
            )
      end

      action :extract_cast_wrong_type, :integer do
        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: %{"type" => "object"},
              cast_response: fn response -> response["title"] end
            )
      end

      action :extract_without_return_with_schema do
        run prompt("openai:gpt-4o",
              prompt: "Extract",
              req_llm: FakeReqLLMWithDynamicSchema,
              response_schema: %{"type" => "object"},
              cast_response: fn _ -> nil end
            )
      end

      action :analyze_with_constrained_map_return, :map do
        description("Test constrained map return schema")
        argument(:text, :string, allow_nil?: false)

        constraints fields: [
                      label: [type: :string, allow_nil?: false],
                      score: [
                        type: :integer,
                        allow_nil?: false,
                        constraints: [min: 1, max: 10]
                      ]
                    ]

        run prompt("openai:gpt-4o",
              prompt: "Score: <%= @input.arguments.text %>",
              req_llm: FakeReqLLMWithConstrainedMapSchema
            )
      end

      action :analyze_without_structured_output, :string do
        description("Test missing structured output")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Analyze: <%= @input.arguments.text %>",
              req_llm: FakeReqLLMWithoutObject
            )
      end

      action :perform_without_return do
        description("Test nil return handling")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Perform the action for: <%= @input.arguments.text %>",
              req_llm: FakeReqLLMWithNullSchema
            )
      end

      action :tool_loop_failure_returns_error, :string do
        description("Test tool loop failure propagation")
        argument(:text, :string, allow_nil?: false)

        run prompt("openai:gpt-4o",
              prompt: "Use tools forever",
              tools: true,
              max_iterations: 1,
              req_llm: FakeReqLLMToolLoopInfiniteToolCalls
            )
      end
    end
  end

  defmodule TestDomain do
    use Ash.Domain, extensions: [AshAi]

    resources do
      resource(TestResource)
    end

    tools do
      tool(:read_test_resources, TestResource, :read)
    end
  end

  defmodule NoDomainResource do
    use Ash.Resource, domain: nil, data_layer: Ash.DataLayer.Ets

    ets do
      private?(true)
    end

    actions do
      default_accept([:*])

      action :tool_requires_resolution_context, :string do
        argument(:text, :string, allow_nil?: false)

        run fn _input, _ctx -> {:ok, "noop"} end
      end
    end
  end

  describe "prompt with tuple format" do
    test "successfully executes with {system, user} tuple prompt" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_sentiment, %{text: "This is amazing!"})
        |> Ash.run_action!()

      assert result.sentiment == "positive"
      assert result.confidence == 0.95
      assert result.keywords == ["great", "excellent"]
    end

    test "EEx template in tuple user message substitutes correctly" do
      TestResource
      |> Ash.ActionInput.for_action(:analyze_sentiment, %{text: "substituted value"})
      |> Ash.run_action!()

      assert_receive {:sentiment_called, context}
      user_message = Enum.find(context.messages, &(&1.role == :user))
      assert content_contains?(user_message.content, "substituted value")
    end
  end

  describe "prompt with string format" do
    test "successfully executes with string prompt" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_string_prompt, %{text: "test input"})
        |> Ash.run_action!()

      assert result == "test_result"

      assert_receive {:generate_object_called, "openai:gpt-4o", context}
      assert %ReqLLM.Context{} = context
      assert length(context.messages) == 2
    end

    test "EEx template substitutes input arguments correctly" do
      TestResource
      |> Ash.ActionInput.for_action(:analyze_with_string_prompt, %{text: "hello world"})
      |> Ash.run_action!()

      assert_receive {:generate_object_called, _model, context}
      system_message = Enum.find(context.messages, &(&1.role == :system))
      assert content_contains?(system_message.content, "hello world")
    end

    test "transform_flow customizes model, req_llm opts, and messages" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_transform_flow, %{text: "hello world"})
        |> Ash.run_action!()

      assert result == "test_result"

      assert_receive {:generate_object_with_opts_called, "openai:gpt-4o-mini", context, opts}
      assert Keyword.get(opts, :trace_id) == "from_transform_flow"

      marker_message =
        Enum.find(context.messages, fn message ->
          message.role == :user && content_contains?(message.content, "transform_flow_marker")
        end)

      assert marker_message
    end

    test "asks for the structured result in a user turn after the tool loop's answer" do
      for action <- [:analyze_with_transform_flow_extra_tool, :analyze_with_anthropic_tool_loop] do
        Process.delete({FakeReqLLMToolLoopWithOptsCapture, :call_count})

        assert "tool_loop_result" ==
                 TestResource
                 |> Ash.ActionInput.for_action(action, %{text: "hello"})
                 |> Ash.run_action!()

        assert_receive {:prompt_generate_object_with_opts_called, _model, context, _opts}

        # The loop's prose answer stays, and the request ends on a user turn,
        # which every provider accepts.
        assert [%{role: :assistant}, %{role: :user} = request] = Enum.take(context.messages, -2)
        assert content_contains?(request.content, "final answer in the required format")
      end
    end

    test "by default, every loop request asks for the result's format, and its last message is the result" do
      Process.delete({FakeReqLLMSchemaInLoop, :call_count})

      assert "from the loop" ==
               TestResource
               |> Ash.ActionInput.for_action(:analyze_with_schema_in_loop, %{text: "hello"})
               |> Ash.run_action!()

      for _request <- 1..2 do
        assert_receive {:schema_in_loop_stream_called, opts}

        assert %ReqLLM.Output{type: :object, schema: %{"properties" => %{"result" => _}}} =
                 opts[:output]
      end

      refute_received :schema_in_loop_generate_object_called
    end

    test "schema_in_loop works the same on OpenAI models with JSON Schema support" do
      Process.delete({FakeReqLLMSchemaInLoop, :call_count})

      assert "from the loop" ==
               TestResource
               |> Ash.ActionInput.for_action(:analyze_schema_in_loop_openai_json_schema, %{
                 text: "hello"
               })
               |> Ash.run_action!()

      assert_receive {:schema_in_loop_stream_called, opts}
      assert %ReqLLM.Output{type: :object} = opts[:output]
      refute_received :schema_in_loop_generate_object_called
    end

    test "schema_in_loop: false always asks for the result in a separate request" do
      Process.delete({FakeReqLLMSchemaInLoop, :call_count})

      assert "from generate_object" ==
               TestResource
               |> Ash.ActionInput.for_action(:analyze_schema_in_loop_off, %{text: "hello"})
               |> Ash.run_action!()

      assert_receive {:schema_in_loop_stream_called, opts}
      refute opts[:output]
      assert_received :schema_in_loop_generate_object_called
    end

    test "schema_in_loop asks for the result as usual when the loop's last message isn't it" do
      Process.delete({FakeReqLLMToolLoopWithOptsCapture, :call_count})

      assert "tool_loop_result" ==
               TestResource
               |> Ash.ActionInput.for_action(:analyze_schema_in_loop_prose, %{text: "hello"})
               |> Ash.run_action!()

      assert_receive {:prompt_generate_object_with_opts_called, _model, _context, _opts}
    end

    test "schema_in_loop leaves models without a format alongside tools alone" do
      Process.delete({FakeReqLLMToolLoopWithOptsCapture, :call_count})

      assert "tool_loop_result" ==
               TestResource
               |> Ash.ActionInput.for_action(:analyze_schema_in_loop_openai, %{text: "hello"})
               |> Ash.run_action!()

      assert_receive {:prompt_tool_loop_stream_called, _model, _messages, opts}
      refute opts[:output]
      assert_receive {:prompt_generate_object_with_opts_called, _model, _context, _opts}
    end

    test "approve_tool_call refuses a call, which the model sees, and the loop goes on" do
      Process.delete({FakeReqLLMToolLoopWithOptsCapture, :call_count})

      assert "tool_loop_result" ==
               TestResource
               |> Ash.ActionInput.for_action(:analyze_with_denied_tool, %{text: "hello"})
               |> Ash.run_action!()

      refute_received {:prompt_extra_tool_called, _}
      assert_receive {:prompt_generate_object_with_opts_called, _model, context, _opts}

      assert Enum.any?(context.messages, fn message ->
               message.role == :tool and
                 content_contains?(message.content, "Not for this action.")
             end)
    end

    test "transform_flow can append extra_tools and forward req_llm_opts into tool loops" do
      Process.delete({FakeReqLLMToolLoopWithOptsCapture, :call_count})

      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_transform_flow_extra_tool, %{text: "hello"})
        |> Ash.run_action!()

      assert result == "tool_loop_result"

      assert_receive {:prompt_tool_loop_stream_called, %{model: "gpt-4o"}, _messages, opts}
      assert Keyword.get(opts, :trace_id) == "from_transform_flow_tool_loop"
      assert Enum.map(Keyword.fetch!(opts, :tools), & &1.name) == ["prompt_extra_tool"]
      assert_receive {:prompt_extra_tool_called, "from extra tool"}

      assert_receive {:prompt_generate_object_with_opts_called, "openai:gpt-4o", context, opts}
      assert Keyword.get(opts, :trace_id) == "from_transform_flow_tool_loop"

      assert Enum.any?(context.messages, fn message ->
               message.role == :tool &&
                 ReqLLM.ToolResult.output_from_message(message) == %{"echo" => "from extra tool"}
             end)
    end
  end

  describe "default prompt" do
    test "omits optional arguments that were not set" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_default_prompt, %{text: "hello world"})
        |> Ash.run_action!()

      assert result == "test_result"

      assert_receive {:generate_object_called, _model, context}
      user_message = Enum.find(context.messages, &(&1.role == :user))
      assert content_contains?(user_message.content, ~s(- text: "hello world"))
      refute content_contains?(user_message.content, "- avoid:")
    end

    test "includes optional arguments that were set" do
      TestResource
      |> Ash.ActionInput.for_action(:analyze_with_default_prompt, %{
        text: "hello world",
        avoid: "spoilers"
      })
      |> Ash.run_action!()

      assert_receive {:generate_object_called, _model, context}
      user_message = Enum.find(context.messages, &(&1.role == :user))
      assert content_contains?(user_message.content, ~s(- avoid: "spoilers"))
    end

    test "returns an argument error when an argument cannot be serialized" do
      assert {:error, %Ash.Error.Invalid{errors: [error]}} =
               TestResource
               |> Ash.ActionInput.for_action(:analyze_unembeddable_with_default_prompt, %{
                 payload: "opaque"
               })
               |> Ash.run_action()

      assert %Ash.Error.Action.InvalidArgument{
               field: :payload,
               message: "cannot be embedded",
               value: "opaque"
             } = error

      refute_received {:generate_object_called, _, _}
    end
  end

  describe "prompt with function format" do
    test "successfully executes with function prompt returning tuple" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_function_prompt, %{text: "test input"})
        |> Ash.run_action!()

      assert result == "test_result"
    end

    test "successfully executes with function prompt returning ReqLLM.Context" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_reqllm_context, %{text: "test input"})
        |> Ash.run_action!()

      assert result == "test_result"

      assert_receive {:generate_object_called, "openai:gpt-4o", context}
      assert %ReqLLM.Context{} = context
    end

    test "user content returned from a prompt function is not evaluated as an EEx template" do
      # If the function-supplied content were run through EEx.eval_string/2, this
      # attacker-controlled argument would execute arbitrary Elixir (RCE).
      payload = "<%= send(self(), :rce_executed) %>"

      TestResource
      |> Ash.ActionInput.for_action(:analyze_with_function_user_content, %{text: payload})
      |> Ash.run_action!()

      refute_received :rce_executed

      assert_receive {:generate_object_called, _model, context}
      user_message = Enum.find(context.messages, &(&1.role == :user))
      assert content_contains?(user_message.content, payload)
    end
  end

  describe "prompt with messages list" do
    test "successfully executes with list of message maps" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_messages_list, %{text: "test input"})
        |> Ash.run_action!()

      assert result == "test_result"
    end

    test "EEx template in message list content substitutes correctly" do
      TestResource
      |> Ash.ActionInput.for_action(:analyze_with_messages_list, %{text: "list template value"})
      |> Ash.run_action!()

      assert_receive {:generate_object_called, _model, context}
      user_message = Enum.find(context.messages, &(&1.role == :user))
      assert content_contains?(user_message.content, "list template value")
    end
  end

  describe "prompt with ReqLLM.Context API" do
    test "supports ReqLLM.Context with content parts for images" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:ocr_with_context_api, %{
          image_url: "https://example.com/image.jpg"
        })
        |> Ash.run_action!()

      assert result.image_text == "Hello World"

      assert_receive {:ocr_called, context}
      assert %ReqLLM.Context{} = context

      user_message = Enum.find(context.messages, &(&1.role == :user))
      assert user_message != nil
      assert is_list(user_message.content)
    end
  end

  describe "error handling" do
    test "propagates ReqLLM errors" do
      error =
        assert_raise Ash.Error.Unknown, fn ->
          TestResource
          |> Ash.ActionInput.for_action(:test_error_handling, %{text: "test"})
          |> Ash.run_action!()
        end

      assert length(error.errors) == 1
      assert hd(error.errors).error =~ "rate limited"
    end

    test "tool loop failures return action errors with reason details" do
      assert {:error, %Ash.Error.Unknown{} = error} =
               TestResource
               |> Ash.ActionInput.for_action(:tool_loop_failure_returns_error, %{text: "loop"})
               |> Ash.run_action()

      assert Enum.any?(error.errors, fn detail ->
               inspect(detail) =~ "Tool loop failed in prompt action" &&
                 inspect(detail) =~ "max_iterations_reached"
             end)
    end

    test "tool setup precondition failure returns action errors instead of raising" do
      action = Ash.Resource.Info.action(NoDomainResource, :tool_requires_resolution_context)

      input = %Ash.ActionInput{
        resource: NoDomainResource,
        action: action,
        arguments: %{text: "hi"}
      }

      assert {:error, error} =
               AshAi.Actions.Prompt.run(
                 input,
                 [
                   model: "openai:gpt-4o",
                   prompt: "Say hi",
                   tools: true,
                   req_llm: FakeReqLLM
                 ],
                 %{}
               )

      assert inspect(error) =~ "Prompt action tool use requires either"
    end
  end

  describe "map returns" do
    test "uses permissive schema for unconstrained map return values" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_map_return, %{text: "map please"})
        |> Ash.run_action!()

      assert result == %{"foo" => "bar", "nested" => %{"n" => 1}}

      assert_receive {:map_schema, schema}
      assert schema["properties"]["result"] in [%{"type" => "object"}, %{type: :object}]
    end
  end

  describe "response_schema" do
    test "a function builds the schema from the input for :term returns" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:extract_term, %{fields: ["title", "tags"]})
        |> Ash.run_action!()

      assert result == %{"title" => "Hello", "tags" => ["a"]}

      assert_receive {:dynamic_schema, schema}

      assert schema == %{
               "type" => "object",
               "properties" => %{
                 "result" => %{
                   "type" => "object",
                   "properties" => %{
                     "title" => %{"type" => "string"},
                     "tags" => %{"type" => "string"}
                   },
                   "required" => ["title", "tags"]
                 }
               },
               "required" => ["result"],
               "additionalProperties" => false
             }
    end

    test "a static schema is allowed for unconstrained :map returns and honors allow_nil?" do
      assert %{"title" => "Hello"} =
               TestResource
               |> Ash.ActionInput.for_action(:extract_map_static, %{})
               |> Ash.run_action!()

      assert_receive {:dynamic_schema, schema}

      assert schema["properties"]["result"] == %{
               "anyOf" => [
                 %{"type" => "null"},
                 %{"type" => "object", "properties" => %{"title" => %{"type" => "string"}}}
               ]
             }
    end

    test "works with AshAi.Actions.Result wrapping :term" do
      assert %AshAi.Actions.Result{result: %{"title" => "Hello"}} =
               TestResource
               |> Ash.ActionInput.for_action(:extract_wrapped_term, %{})
               |> Ash.run_action!()

      assert_receive {:dynamic_schema, schema}
      assert schema["properties"]["result"] == %{"type" => "object"}
    end

    test "an error from the function is returned without calling the model" do
      assert {:error, error} =
               TestResource
               |> Ash.ActionInput.for_action(:extract_schema_error, %{})
               |> Ash.run_action()

      assert Exception.message(error) =~ "no schema for you"
      refute_received {:dynamic_schema, _}
    end

    test "a non-map schema is an error" do
      assert {:error, error} =
               TestResource
               |> Ash.ActionInput.for_action(:extract_invalid_schema, %{})
               |> Ash.run_action()

      assert Exception.message(error) =~ "must be a JSON Schema map"
      refute_received {:dynamic_schema, _}
    end

    test "is rejected for return types other than :term or an unconstrained :map" do
      for action <- [:extract_string_with_schema, :extract_constrained_map_with_schema] do
        assert {:error, error} =
                 TestResource
                 |> Ash.ActionInput.for_action(action, %{})
                 |> Ash.run_action()

        assert Exception.message(error) =~ "`response_schema` requires the action to return"
      end

      refute_received {:dynamic_schema, _}
    end
  end

  describe "cast_response" do
    test "turns the response into a non-map return type" do
      assert "Hello" ==
               TestResource
               |> Ash.ActionInput.for_action(:extract_string_with_cast, %{})
               |> Ash.run_action!()

      assert_receive {:dynamic_schema, schema}
      assert schema["properties"]["result"] == %{"type" => "object"}
    end

    test "receives the input and its output is cast to the constrained return type" do
      assert %{title: "Re:Hello", tag_count: 1} ==
               TestResource
               |> Ash.ActionInput.for_action(:extract_constrained_map_with_cast, %{prefix: "Re:"})
               |> Ash.run_action!()
    end

    test "an error from cast_response is returned" do
      assert {:error, error} =
               TestResource
               |> Ash.ActionInput.for_action(:extract_cast_error, %{})
               |> Ash.run_action()

      assert Exception.message(error) =~ "could not cast"
    end

    test "output that doesn't cast into the return type is an error" do
      assert {:error, error} =
               TestResource
               |> Ash.ActionInput.for_action(:extract_cast_wrong_type, %{})
               |> Ash.run_action()

      assert Exception.message(error) =~ "Failed to cast LLM response"
    end

    test "response_schema still requires a return type" do
      assert {:error, error} =
               TestResource
               |> Ash.ActionInput.for_action(:extract_without_return_with_schema, %{})
               |> Ash.run_action()

      assert Exception.message(error) =~ "requires the action to declare a return type"
      refute_received {:dynamic_schema, _}
    end
  end

  describe "constrained returns" do
    test "sends a JSON schema with string keys throughout" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:analyze_with_constrained_map_return, %{text: "great"})
        |> Ash.run_action!()

      assert result == %{label: "positive", score: 7}

      assert_receive {:constrained_map_schema, schema}

      # Providers normalize schemas (e.g. stripping unsupported `minimum`/`maximum`)
      # by string key, so atom keys from the return type must not leak through.
      assert schema == schema |> Jason.encode!() |> Jason.decode!()

      assert %{"type" => "integer", "minimum" => 1, "maximum" => 10} =
               schema["properties"]["result"]["properties"]["score"]
    end
  end

  describe "missing structured output" do
    test "returns a refusal error instead of casting nil" do
      assert {:error, error} =
               TestResource
               |> Ash.ActionInput.for_action(:analyze_without_structured_output, %{text: "hi"})
               |> Ash.run_action()

      assert Exception.message(error) =~
               "The model refused the request (category: reasoning_extraction)"

      assert Exception.message(error) =~ "anthropic_fallbacks"
    end
  end

  describe "nil returns" do
    test "uses the legacy null result wrapper for actions without declared returns" do
      result =
        TestResource
        |> Ash.ActionInput.for_action(:perform_without_return, %{text: "do it"})
        |> Ash.run_action!()

      assert result == :ok

      assert_receive {:null_schema, schema}

      assert schema == %{
               "type" => "object",
               "properties" => %{"result" => %{"type" => "null"}},
               "required" => ["result"],
               "additionalProperties" => false
             }
    end
  end

  def prompt_extra_tool do
    ReqLLM.Tool.new!(
      name: "prompt_extra_tool",
      description: "Prompt-only extra tool",
      parameter_schema: [
        message: [type: :string, required: true]
      ],
      callback: fn arguments ->
        message = arguments[:message] || arguments["message"]
        send(self(), {:prompt_extra_tool_called, message})
        {:ok, %{"echo" => message}}
      end
    )
  end
end
