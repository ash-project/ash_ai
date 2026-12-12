# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

if Code.ensure_loaded?(ReqLLM) do
  defmodule AshAi.Actions.Prompt do
    require Logger
    alias __MODULE__.FlowState

    @prompt_template {"""
                      You are responsible for performing the `<%= @input.action.name %>` action.

                      <%= if @input.action.description do %>
                      # Description
                      <%= @input.action.description %>
                      <% end %>

                      ## Inputs
                      <%= for argument <- @input.action.arguments do %>
                      - <%= argument.name %><%= if argument.description do %>: <%= argument.description %>
                      <% end %>
                      <% end %>
                      """,
                      """
                      # Action Inputs

                      <%= for argument <- @input.action.arguments,
                          {:ok, value} <- [Ash.ActionInput.fetch_argument(@input, argument.name)],
                          {:ok, value} = Ash.Type.dump_to_embedded(argument.type, value, argument.constraints) do %>
                        - <%= argument.name %>: <%= Jason.encode!(value) %>
                      <% end %>
                      """}
    @moduledoc """
    A generic action impl that returns structured outputs from an LLM matching the action return.

    Uses ReqLLM for structured output generation with model specifications as strings.

    ## Example

    ```elixir
    action :analyze_sentiment, :atom do
      constraints one_of: [:positive, :negative]

      description \"\"\"
      Analyzes the sentiment of a given piece of text to determine if it is overall positive or negative.
      \"\"\"

      argument :text, :string do
        allow_nil? false
        description "The text for analysis."
      end

      run prompt("openai:gpt-4o",
        prompt: {"You are a sentiment analyzer", "Analyze: <%= @input.arguments.text %>"}
      )
    end
    ```

    ## Model Specification

    The first argument to `prompt/2` is a model specification string in the format `"provider:model-name"`.
    Valid model strings can be browsed at https://llmdb.xyz.
    Examples: `"openai:gpt-4o"`, `"anthropic:claude-haiku-4-5"`, `"openai:gpt-4o-mini"`.

    ## Options

    - `:prompt` - A custom prompt. Supports multiple formats - see the prompt section below.
    - `:req_llm` - Override the ReqLLM module (useful for testing with mocks).
    - `:req_llm_opts` - Additional ReqLLM request options passed through to generation and tool loops.
    - `:transform_flow` - ReqLLM-native flow customization hook (`fn flow_state, context -> flow_state end`).
    - `:tools` - `false`, `true`, or a list of tool names to allow tool-calling in the action.
    - `:extra_tools` - Additional arbitrary `ReqLLM.Tool`s to expose during tool-calling.
    - `:max_iterations` - Maximum tool-loop iterations. Defaults to `:infinity` for prompt actions.
    - `:approve_tool_call` - Decides each tool call before it runs, as in `AshAi.ToolLoop`:
      return `:ok` or `{:deny, reason}` (a prompt action can't wait for approval, so `:ask`
      is treated as a denial). Lets actions share one set of tools, and so one cached
      prompt prefix, while each allows only some of them.
    - `:verbose?` - When true, logs tool-loop lifecycle events with `Logger.debug/1`.
    - `:response_schema` - A JSON Schema for the result, or a function returning one. See below.
    - `:schema_in_loop` - When tools are used, ask for the result's format on every
      request of the tool loop, so its last message is the result. Anthropic only for now;
      see below.
    - `:cast_response` - A function turning the model's response into the return type. See below.

    ## Dynamic response schemas

    By default the structured output schema is derived from the action's return type.
    When the shape of the result depends on the input, return `:term` (or a `:map`
    without `fields` constraints) and provide `:response_schema`. It is either a JSON
    Schema map or a function (`fn input, context -> schema end`, also arity 1 or 0)
    returning a schema, `{:ok, schema}`, or `{:error, error}`.

    The schema describes the result value itself; it is wrapped in the same
    `{"result": ...}` envelope used for derived schemas, including `null` when the
    action has `allow_nil? true`. The model's output is returned as decoded JSON,
    with string keys.

    For any other return type, also provide `:cast_response`: a function
    (`fn response, input, context -> value end`, also arity 2 or 1) that turns the
    decoded `result` value into the return type. It may return the value,
    `{:ok, value}`, or `{:error, error}`. Its output is still cast to the return type
    and checked against its constraints. When the action has `allow_nil? true` it is
    also called with `nil`.

    ```elixir
    action :extract, MyApp.Extraction do
      argument :fields, {:array, :string}, allow_nil?: false

      run prompt("openai:gpt-4o",
        response_schema: fn input, _context -> MyApp.Extraction.schema_for(input.arguments.fields) end,
        cast_response: fn response, input, _context ->
          MyApp.Extraction.from_response(response, input.arguments.fields)
        end
      )
    end
    ```

    ```elixir
    action :extract, :map do
      argument :text, :string, allow_nil?: false
      argument :fields, {:array, :string}, allow_nil?: false

      run prompt("openai:gpt-4o",
        prompt: {"Extract the requested fields.", "<%= @input.arguments.text %>"},
        response_schema: fn input, _context ->
          %{
            "type" => "object",
            "properties" => Map.new(input.arguments.fields, &{&1, %{"type" => "string"}}),
            "required" => input.arguments.fields,
            "additionalProperties" => false
          }
        end
      )
    end
    ```

    ## The result's format in the tool loop

    By default, a prompt action that uses tools runs its tool loop, then asks for the
    result in a separate structured-output request. That request changes the output
    format, which Anthropic's prompt cache treats as a new prompt, so the whole
    conversation is sent again at full price, and the model answers twice.

    With `schema_in_loop: true` on an Anthropic model, every request of the loop asks
    for the result's format (`output_config.format`). The model calls tools as usual and
    its last message is the result, so there is no further request and the cache holds
    throughout. It writes nothing but the result: text between tool calls is left out.
    If the last message isn't the result (or the model isn't Anthropic's), the result is
    asked for as usual.

    ## Model metadata

    Return `AshAi.Actions.Result` with `of:` naming the real return type to also
    receive the model that answered and token usage (summed across the tool loop
    and the final generation).

    ## Behavior Notes

    - Tool-loop failures are returned as action errors with loop reason details.
    - Unconstrained `:map` return types use a permissive map schema (`type: object`).

    ## Prompt Formats

    The prompt by default is generated using the action and input descriptions. You can provide your own prompt
    via the `prompt` option which supports multiple formats:

    ### Supported Formats

    1. **String (EEx template)**: `"Analyze this: <%= @input.arguments.text %>"`
    2. **{System, User} tuple**: `{"You are an expert", "Analyze: <%= @input.arguments.text %>"}`
    3. **ReqLLM.Context**: Pass a context directly (canonical format)
    4. **List of messages**: Maps with role/content, ReqLLM.Message structs, or mixed
    5. **Function returning any of the above**: `fn input, context -> ... end`

    ### Using ReqLLM.Context (Recommended)

    ```elixir
    import ReqLLM.Context

    run prompt("openai:gpt-4o",
      prompt: fn input, _ctx ->
        ReqLLM.Context.new([
          system("You are an OCR expert"),
          user([
            ReqLLM.Message.ContentPart.text("Extract text from this image"),
            ReqLLM.Message.ContentPart.image_url(input.arguments.image_url)
          ])
        ])
      end
    )
    ```

    ### Legacy Map Format

    For convenience, loose maps with role/content keys are also supported:

    ```elixir
    [
      %{role: "system", content: "You are an OCR expert"},
      %{role: "user", content: "Extract text: <%= @input.arguments.text %>"}
    ]
    ```

    The default prompt template is:

    ```elixir
    #{inspect(@prompt_template, pretty: true)}
    ```
    """
    use Ash.Resource.Actions.Implementation

    @result_request "Now give your final answer in the required format."

    def run(input, opts, context) do
      model = resolve_model_spec(opts[:model], input, context)
      action = input.action
      {returns, constraints} = AshAi.Actions.Result.unwrap(action.returns, action.constraints)

      req_llm_module = Keyword.get(opts, :req_llm, ReqLLM)
      req_llm_opts = Keyword.get(opts, :req_llm_opts, [])

      with {:ok, schema} <-
             build_json_schema(action.allow_nil?, returns, constraints, input, opts, context),
           {:ok, initial_context} <- build_context(input, opts, context),
           flow_state =
             build_flow_state(initial_context, model, req_llm_module, req_llm_opts, context, opts),
           {:ok, flow_state} <- apply_flow_customizations(flow_state, context, opts),
           {:ok, final_context, loop_usage, answer} <-
             maybe_run_tools(flow_state, schema, input, opts),
           {:ok, generated} <-
             answer ||
               flow_state.req_llm.generate_object(
                 flow_state.model,
                 final_context,
                 schema,
                 flow_state.req_llm_opts
               ),
           {:ok, result, response} <- extract_generated(generated),
           {:ok, result} <- apply_cast_response(unwrap_result(result), input, opts, context) do
        # `cast_result/3` returns a bare `:ok` for actions without a return type.
        with {:ok, value} <- cast_result(result, returns, constraints) do
          wrap_result(value, response, loop_usage, action)
        end
      else
        {:error, error} ->
          {:error, error}
      end
    end

    # A response without an object means the model produced no parseable structured
    # output (e.g. a refusal or a truncated response); report why instead of casting nil.
    defp extract_generated(%{object: nil} = response) do
      {:error, Ash.Error.Unknown.UnknownError.exception(error: missing_output_message(response))}
    end

    defp extract_generated(%{object: result} = response), do: {:ok, result, response}
    defp extract_generated(result) when is_map(result), do: {:ok, result, nil}

    defp missing_output_message(response) do
      case Map.get(response, :finish_reason) do
        :content_filter ->
          category =
            case get_in(Map.get(response, :provider_meta) || %{}, ["stop_details", "category"]) do
              nil -> ""
              category -> " (category: #{category})"
            end

          "The model refused the request#{category}. For Anthropic models, server-side " <>
            "fallbacks can retry refused requests on another model: " <>
            ~s|req_llm_opts: [provider_options: [anthropic_fallbacks: "default"]]|

        finish_reason ->
          "The model returned no structured output (finish reason: #{inspect(finish_reason)})"
      end
    end

    defp resolve_model_spec(model, input, context) when is_function(model, 2) do
      resolve_model_spec(model.(input, context), input, context)
    end

    defp resolve_model_spec(model, input, context) when is_function(model, 1) do
      resolve_model_spec(model.(input), input, context)
    end

    defp resolve_model_spec(model, _input, _context) when is_function(model, 0) do
      model.()
    end

    defp resolve_model_spec(model, _input, _context), do: model

    defp build_flow_state(reqllm_context, model, req_llm_module, req_llm_opts, context, opts) do
      %FlowState{
        model: model,
        req_llm: req_llm_module,
        req_llm_opts: req_llm_opts,
        messages: reqllm_context.messages,
        tool_selection: Keyword.get(opts, :tools, false),
        extra_tools: Keyword.get(opts, :extra_tools, []),
        max_iterations: Keyword.get(opts, :max_iterations, :infinity),
        strict: Keyword.get(opts, :strict, true),
        verbose?: Keyword.get(opts, :verbose?, false),
        on_tool_start: opts[:on_tool_start],
        on_tool_end: opts[:on_tool_end],
        actor: Map.get(context, :actor),
        tenant: Map.get(context, :tenant),
        source_context: Map.get(context, :source_context) || %{}
      }
    end

    defp apply_flow_customizations(flow_state, context, opts) do
      apply_transform_flow(flow_state, opts[:transform_flow], context)
    end

    defp apply_transform_flow(flow_state, nil, _context), do: {:ok, flow_state}

    defp apply_transform_flow(flow_state, transform_flow, context)
         when is_function(transform_flow, 2) do
      case run_flow_callback(:transform_flow, fn -> transform_flow.(flow_state, context) end) do
        {:ok, %FlowState{} = transformed} ->
          {:ok, transformed}

        {:ok, {:ok, %FlowState{} = transformed}} ->
          {:ok, transformed}

        {:ok, {:error, reason}} ->
          {:error, callback_error(:transform_flow, reason)}

        {:ok, other} ->
          {:error,
           invalid_callback_result(:transform_flow, "AshAi.Actions.Prompt.FlowState", other)}

        {:error, error} ->
          {:error, error}
      end
    end

    defp apply_transform_flow(_flow_state, transform_flow, _context) do
      {:error, invalid_callback_option(:transform_flow, transform_flow)}
    end

    defp run_flow_callback(callback_name, fun) do
      {:ok, fun.()}
    rescue
      error ->
        {:error,
         Ash.Error.Unknown.UnknownError.exception(
           error:
             "#{callback_name} callback raised: #{Exception.format(:error, error, __STACKTRACE__)}"
         )}
    end

    defp callback_error(callback_name, reason) do
      Ash.Error.Unknown.UnknownError.exception(
        error: "#{callback_name} callback returned error: #{inspect(reason)}"
      )
    end

    defp invalid_callback_result(callback_name, expected, result) do
      Ash.Error.Unknown.UnknownError.exception(
        error: """
        #{callback_name} callback must return #{expected} (or {:ok, value}).
        Got: #{inspect(result)}
        """
      )
    end

    defp invalid_callback_option(callback_name, value) do
      Ash.Error.Unknown.UnknownError.exception(
        error: "#{callback_name} must be a 2-arity function, got: #{inspect(value)}"
      )
    end

    defp maybe_run_tools(flow_state, schema, input, opts) do
      if should_run_tool_loop?(flow_state) do
        {schema_in_loop?, loop_state} = maybe_put_schema_in_loop(flow_state, schema, opts)

        case prompt_loop_opts(loop_state.tool_selection, input, loop_state, opts) do
          {:ok, loop_opts} ->
            case AshAi.ToolLoop.run(loop_state.messages, loop_opts) do
              {:ok, %AshAi.ToolLoop.Result{messages: messages, usage: usage} = result} ->
                case schema_in_loop? && result_from_loop(result) do
                  {:ok, object} ->
                    answer = %{object: object, model: model_id(flow_state.model), usage: nil}
                    {:ok, ReqLLM.Context.new(messages), usage || %{}, {:ok, answer}}

                  _ ->
                    messages = ask_for_result(messages)
                    {:ok, ReqLLM.Context.new(messages), usage || %{}, nil}
                end

              {:error, reason} ->
                if flow_state.verbose? do
                  Logger.debug(fn ->
                    "AshAi.Actions.Prompt tool loop failed: #{inspect(reason)}"
                  end)
                end

                {:error,
                 Ash.Error.Unknown.UnknownError.exception(
                   error: "Tool loop failed in prompt action: #{inspect(reason)}"
                 )}
            end

          {:error, error} ->
            {:error, error}
        end
      else
        {:ok, ReqLLM.Context.new(flow_state.messages), %{}, nil}
      end
    end

    # `schema_in_loop: true`: each loop request asks for the result's format, so the
    # loop's last message is the result. Anthropic's `output_config.format` only; other
    # providers keep the separate request.
    defp maybe_put_schema_in_loop(flow_state, schema, opts) do
      if Keyword.get(opts, :schema_in_loop, false) and provider(flow_state.model) == :anthropic do
        format = %{type: "json_schema", schema: anthropic_schema(schema)}

        req_llm_opts =
          Keyword.update(
            flow_state.req_llm_opts,
            :provider_options,
            [output_config: %{format: format}],
            fn provider_opts ->
              Keyword.update(
                provider_opts,
                :output_config,
                %{format: format},
                &Map.put(&1, :format, format)
              )
            end
          )

        {true, %{flow_state | req_llm_opts: req_llm_opts}}
      else
        {false, flow_state}
      end
    end

    # The loop's last message, when it's the result.
    defp result_from_loop(%AshAi.ToolLoop.Result{status: :complete, final_text: text})
         when is_binary(text) do
      case Jason.decode(text) do
        {:ok, %{"result" => _} = object} -> {:ok, object}
        _ -> :error
      end
    end

    defp result_from_loop(_result), do: :error

    # What Anthropic's structured outputs accept, as ReqLLM sends for `generate_object`:
    # no numeric or length constraints, and every object property required.
    defp anthropic_schema(%{} = schema) do
      schema
      |> Map.drop(["minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"])
      |> Map.new(fn
        {"properties", props} when is_map(props) ->
          {"properties", Map.new(props, fn {k, v} -> {k, anthropic_schema(v)} end)}

        {k, v} when is_map(v) ->
          {k, anthropic_schema(v)}

        {k, v} when is_list(v) ->
          {k, Enum.map(v, &anthropic_schema/1)}

        {k, v} ->
          {k, v}
      end)
      |> require_all_properties()
    end

    defp anthropic_schema(value), do: value

    defp require_all_properties(%{"type" => "object", "properties" => props} = schema),
      do: Map.merge(schema, %{"required" => Map.keys(props), "additionalProperties" => false})

    defp require_all_properties(schema), do: schema

    defp provider(model) do
      case ReqLLM.model(model) do
        {:ok, %{provider: provider}} -> provider
        _ -> nil
      end
    end

    # Nothing waits for approval in a prompt action.
    defp approve_tool_call(nil), do: nil

    defp approve_tool_call(approve) when is_function(approve, 2) do
      fn call, context ->
        case approve.(call, context) do
          :ask -> {:deny, "Not allowed here."}
          decision -> decision
        end
      end
    end

    defp model_id(model) do
      case ReqLLM.model(model) do
        {:ok, %{id: id}} -> id
        _ -> nil
      end
    end

    # The structured output request continues the tool loop's conversation,
    # which ends with the model's answer in prose. Sending that as the last
    # message would be an assistant prefill, which Anthropic rejects, so ask for
    # the result in a user turn instead.
    defp ask_for_result(messages) do
      case List.last(messages) do
        %{role: :assistant} ->
          messages ++ [ReqLLM.Context.user(@result_request)]

        _ ->
          messages
      end
    end

    # When the action returns `AshAi.Actions.Result`, attach the model that answered
    # and the usage summed across the tool loop and the final generation.
    defp wrap_result(value, response, loop_usage, action) do
      if AshAi.Actions.Result.wrapped?(action.returns) do
        usage = sum_usage(loop_usage, response && Map.get(response, :usage))
        wrapped = AshAi.Actions.Result.wrap(value, response, usage)

        with {:ok, value} <- Ash.Type.cast_input(action.returns, wrapped, action.constraints),
             {:ok, value} <-
               Ash.Type.apply_constraints(action.returns, value, action.constraints) do
          {:ok, value}
        else
          {:error, error} -> {:error, "Failed to cast LLM response: #{inspect(error)}"}
          :error -> {:error, "Failed to cast LLM response: #{inspect(wrapped)}"}
        end
      else
        {:ok, value}
      end
    end

    defp sum_usage(loop_usage, generation_usage) do
      loop_usage = if is_map(loop_usage), do: loop_usage, else: %{}

      case generation_usage do
        usage when is_map(usage) and map_size(usage) > 0 ->
          Map.merge(loop_usage, usage, fn
            _key, a, b when is_number(a) and is_number(b) -> a + b
            _key, _a, b -> b
          end)

        _ ->
          if map_size(loop_usage) == 0, do: nil, else: loop_usage
      end
    end

    defp prompt_loop_opts(tool_selection, input, flow_state, opts) do
      domain = Ash.Resource.Info.domain(input.resource)

      base_opts =
        [
          model: flow_state.model,
          req_llm: flow_state.req_llm,
          req_llm_opts: flow_state.req_llm_opts,
          max_iterations: flow_state.max_iterations,
          actor: flow_state.actor,
          tenant: flow_state.tenant,
          context: flow_state.source_context,
          strict: flow_state.strict,
          tools: tool_selection,
          extra_tools: flow_state.extra_tools
        ]
        |> maybe_put_option(:approve_tool_call, approve_tool_call(opts[:approve_tool_call]))
        |> maybe_put_option(
          :on_tool_start,
          compose_callbacks(
            verbose_tool_start_callback(flow_state.verbose?),
            flow_state.on_tool_start
          )
        )
        |> maybe_put_option(
          :on_tool_end,
          compose_callbacks(
            verbose_tool_end_callback(flow_state.verbose?),
            flow_state.on_tool_end
          )
        )

      cond do
        needs_ash_tools?(tool_selection) == false ->
          {:ok, base_opts}

        Keyword.has_key?(opts, :actions) ->
          {:ok, Keyword.put(base_opts, :actions, Keyword.fetch!(opts, :actions))}

        Keyword.has_key?(opts, :otp_app) ->
          {:ok, Keyword.put(base_opts, :otp_app, Keyword.fetch!(opts, :otp_app))}

        domain ->
          domain_actions =
            domain
            |> AshAi.Info.tools()
            |> Enum.group_by(& &1.resource, & &1.action)
            |> Map.to_list()

          {:ok, Keyword.put(base_opts, :actions, domain_actions)}

        true ->
          {:error,
           Ash.Error.Unknown.UnknownError.exception(
             error: """
             Prompt action tool use requires either:
             - `otp_app: :your_app`, or
             - explicit `actions: [{Resource, [:action]}]`, or
             - a resource with a resolvable Ash domain.
             """
           )}
      end
    end

    defp should_run_tool_loop?(flow_state) do
      needs_ash_tools?(flow_state.tool_selection) or flow_state.extra_tools != []
    end

    defp needs_ash_tools?(tool_selection) do
      tool_selection == true or (is_list(tool_selection) and tool_selection != [])
    end

    defp build_json_schema(allow_nil?, returns, constraints, input, opts, context) do
      with {:ok, inner_schema} <-
             result_inner_schema(
               returns,
               constraints,
               opts[:response_schema],
               input,
               opts,
               context
             ) do
        schema = wrap_result_schema(allow_nil?, inner_schema)

        # A `response_schema` is used as given
        defs =
          if opts[:response_schema] do
            %{}
          else
            AshAi.OpenApi.json_schema_defs([%{type: returns, constraints: constraints}], nil)
          end

        if defs == %{} do
          {:ok, schema}
        else
          {:ok, Map.put(schema, "$defs", defs)}
        end
      end
    end

    defp wrap_result_schema(_allow_nil?, nil) do
      %{
        "type" => "object",
        "properties" => %{
          "result" => %{"type" => "null"}
        },
        "required" => ["result"],
        "additionalProperties" => false
      }
    end

    defp wrap_result_schema(allow_nil?, inner_schema) do
      result_schema =
        if allow_nil? do
          %{"anyOf" => [%{"type" => "null"}, inner_schema]}
        else
          inner_schema
        end

      %{
        "type" => "object",
        "properties" => %{
          "result" => result_schema
        },
        "required" => ["result"],
        "additionalProperties" => false
      }
      # The return type's schema has atom keys, but providers post-process the
      # schema by string key (e.g. stripping unsupported `minimum`/`maximum`).
      |> Jason.encode!()
      |> Jason.decode!()
    end

    defp result_inner_schema(nil, _constraints, nil, _input, _opts, _context), do: {:ok, nil}

    defp result_inner_schema(returns, constraints, nil, _input, opts, _context) do
      schema =
        %{returns: returns, constraints: constraints}
        |> return_inner_schema()
        |> Jason.encode!()
        |> Jason.decode!()

      if Keyword.get(opts, :strict, true),
        do: {:ok, AshAi.Tool.Schema.make_strict_schema(schema)},
        else: {:ok, schema}
    end

    defp result_inner_schema(nil, _constraints, _response_schema, _input, _opts, _context) do
      {:error,
       Ash.Error.Unknown.UnknownError.exception(
         error: "`response_schema` requires the action to declare a return type"
       )}
    end

    defp result_inner_schema(returns, constraints, response_schema, input, opts, context) do
      if opts[:cast_response] || dynamic_schema_return?(returns, constraints) do
        resolve_response_schema(response_schema, input, context)
      else
        {:error,
         Ash.Error.Unknown.UnknownError.exception(
           error: """
           `response_schema` requires the action to return `:term` or a `:map` without `fields` constraints,
           unless `cast_response` is provided to turn the response into the return type.
           Got: #{inspect(returns)} with constraints #{inspect(constraints)}
           """
         )}
      end
    end

    # Without `cast_response`, the model's output is cast straight into the return
    # type, so a custom schema is limited to return types that accept any shape.
    defp dynamic_schema_return?(returns, constraints) do
      case Ash.Type.get_type(returns) do
        Ash.Type.Term -> true
        Ash.Type.Map -> unconstrained_map_return?(constraints)
        _ -> false
      end
    end

    defp resolve_response_schema(response_schema, input, context)
         when is_function(response_schema, 2) do
      normalize_response_schema(response_schema.(input, context))
    end

    defp resolve_response_schema(response_schema, input, _context)
         when is_function(response_schema, 1) do
      normalize_response_schema(response_schema.(input))
    end

    defp resolve_response_schema(response_schema, _input, _context)
         when is_function(response_schema, 0) do
      normalize_response_schema(response_schema.())
    end

    defp resolve_response_schema(response_schema, _input, _context) do
      normalize_response_schema(response_schema)
    end

    defp apply_cast_response(result, input, opts, context) do
      case opts[:cast_response] do
        nil ->
          {:ok, result}

        fun when is_function(fun, 3) ->
          normalize_cast_response(fun.(result, input, context))

        fun when is_function(fun, 2) ->
          normalize_cast_response(fun.(result, input))

        fun when is_function(fun, 1) ->
          normalize_cast_response(fun.(result))

        other ->
          {:error,
           Ash.Error.Unknown.UnknownError.exception(
             error:
               "`cast_response` must be a function of arity 1, 2, or 3, got: #{inspect(other)}"
           )}
      end
    end

    defp normalize_cast_response({:ok, value}), do: {:ok, value}
    defp normalize_cast_response({:error, error}), do: {:error, error}
    defp normalize_cast_response(value), do: {:ok, value}

    defp normalize_response_schema({:ok, schema}), do: normalize_response_schema(schema)
    defp normalize_response_schema({:error, error}), do: {:error, error}
    defp normalize_response_schema(schema) when is_map(schema), do: {:ok, schema}

    defp normalize_response_schema(other) do
      {:error,
       Ash.Error.Unknown.UnknownError.exception(
         error: "`response_schema` must be a JSON Schema map, got: #{inspect(other)}"
       )}
    end

    defp return_inner_schema(%{returns: :map} = action) do
      if unconstrained_map_return?(action.constraints) do
        %{"type" => "object"}
      else
        AshAi.OpenApi.resource_write_attribute_type(
          %{name: :result, type: action.returns, constraints: action.constraints},
          nil,
          :create
        )
      end
    end

    defp return_inner_schema(action) do
      AshAi.OpenApi.resource_write_attribute_type(
        %{name: :result, type: action.returns, constraints: action.constraints},
        nil,
        :create
      )
    end

    defp unconstrained_map_return?(constraints) do
      Keyword.get(constraints, :fields) in [nil, []]
    end

    defp compose_callbacks(nil, nil), do: nil
    defp compose_callbacks(callback, nil) when is_function(callback, 1), do: callback
    defp compose_callbacks(nil, callback) when is_function(callback, 1), do: callback

    defp compose_callbacks(first, second) when is_function(first, 1) and is_function(second, 1) do
      fn event ->
        first.(event)
        second.(event)
      end
    end

    defp verbose_tool_start_callback(false), do: nil

    defp verbose_tool_start_callback(true) do
      fn event ->
        Logger.debug(fn ->
          "AshAi.Actions.Prompt tool start tool=#{event.tool_name} action=#{event.action} arguments=#{inspect(event.arguments)}"
        end)
      end
    end

    defp verbose_tool_end_callback(false), do: nil

    defp verbose_tool_end_callback(true) do
      fn event ->
        Logger.debug(fn ->
          "AshAi.Actions.Prompt tool end tool=#{event.tool_name} result=#{inspect(event.result)}"
        end)
      end
    end

    defp maybe_put_option(opts, _key, nil), do: opts
    defp maybe_put_option(opts, key, value), do: Keyword.put(opts, key, value)

    defp cast_result(result, nil, _constraints) do
      case result do
        nil ->
          :ok

        value ->
          {:error, "Failed to cast LLM response: expected nil return, got: #{inspect(value)}"}
      end
    end

    defp cast_result(result, returns, constraints) do
      with {:ok, value} <- Ash.Type.cast_input(returns, result, constraints),
           {:ok, value} <- Ash.Type.apply_constraints(returns, value, constraints) do
        {:ok, value}
      else
        {:error, error} ->
          {:error, "Failed to cast LLM response: #{inspect(error)}. Response: #{inspect(result)}"}
      end
    end

    defp unwrap_result(%{"result" => value}), do: value
    defp unwrap_result(%{result: value}), do: value
    defp unwrap_result(value), do: value

    defp build_context(input, opts, context) do
      case Keyword.get(opts, :prompt) do
        nil ->
          # The default template renders every argument that was set, so report one
          # that can't be serialized as an argument error rather than a render crash.
          with {:ok, _arguments} <- AshAi.Actions.Arguments.dump(input) do
            {:ok, normalize_to_context(@prompt_template, input, context, true)}
          end

        func when is_function(func, 2) ->
          # Content returned from the prompt function is produced at runtime and
          # is frequently built from action arguments (user input). Running it
          # through EEx would compile that text as Elixir source (RCE), so it is
          # used verbatim. EEx templating remains available for the statically
          # configured prompt forms in the other clause.
          {:ok, normalize_to_context(func.(input, context), input, context, false)}

        other ->
          {:ok, normalize_to_context(other, input, context, true)}
      end
    end

    defp normalize_to_context(prompt, input, context, eex?) do
      case prompt do
        # Already a ReqLLM.Context - pass through
        %ReqLLM.Context{} = ctx ->
          ctx

        # String template - evaluate and create system + user messages
        prompt when is_binary(prompt) ->
          system_prompt = maybe_eval_template(prompt, input, context, eex?)

          ReqLLM.Context.new([
            ReqLLM.Context.system(system_prompt),
            ReqLLM.Context.user("Perform the action")
          ])

        # {system, user} tuple - evaluate both templates
        {system, user} when is_binary(system) and is_binary(user) ->
          system_prompt = maybe_eval_template(system, input, context, eex?)
          user_message = maybe_eval_template(user, input, context, eex?)

          ReqLLM.Context.new([
            ReqLLM.Context.system(system_prompt),
            ReqLLM.Context.user(user_message)
          ])

        # List of messages - process EEx templates in string content, then normalize
        messages when is_list(messages) ->
          processed = process_message_templates(messages, input, context, eex?)
          ReqLLM.Context.normalize!(processed, convert_loose: true)
      end
    end

    defp process_message_templates(messages, input, context, eex?) do
      Enum.map(messages, fn msg ->
        case msg do
          # ReqLLM.Message struct - process content if it's a string
          %ReqLLM.Message{content: content} = message when is_binary(content) ->
            %{message | content: maybe_eval_template(content, input, context, eex?)}

          %ReqLLM.Message{} = message ->
            message

          # Loose map with string keys
          %{"content" => content} = map when is_binary(content) ->
            Map.put(map, "content", maybe_eval_template(content, input, context, eex?))

          # Loose map with atom keys
          %{content: content} = map when is_binary(content) ->
            Map.put(map, :content, maybe_eval_template(content, input, context, eex?))

          # Pass through anything else (ReqLLM.Context.normalize will handle it)
          other ->
            other
        end
      end)
    end

    # Only statically-configured prompt templates are evaluated as EEx. Content
    # supplied at runtime (from a `prompt` function) is returned verbatim so that
    # attacker-controlled text is never compiled as Elixir source.
    defp maybe_eval_template(content, _input, _context, false), do: content

    # sobelow_skip ["RCE.EEx"]
    defp maybe_eval_template(content, input, context, true) do
      EEx.eval_string(content, assigns: [input: input, context: context])
    end
  end
else
  defmodule AshAi.Actions.Prompt do
    @moduledoc "Requires the `req_llm` dependency."

    use Ash.Resource.Actions.Implementation

    @impl true
    def run(_input, _opts, _context),
      do: AshAi.Dependencies.require_req_llm!("`AshAi.Actions.Prompt`")
  end
end
