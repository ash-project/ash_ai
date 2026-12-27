# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAi do
  @moduledoc """
  Documentation for `AshAi`.
  """

  defstruct []

  require Logger

  use Spark.Dsl.Extension,
    sections: AshAi.Dsl.sections(),
    imports: [AshAi.Actions],
    transformers: [
      AshAi.Transformers.Vectorize,
      AshAi.Transformers.ResourceTools,
      AshAi.Transformers.McpApps
    ],
    verifiers: [AshAi.Verifiers.McpResourceActions]

  defmodule Tool do
    @moduledoc "An action exposed to LLM agents"
    defstruct [
      :name,
      :resource,
      :action,
      :load,
      :select,
      :async,
      :domain,
      :identity,
      :get_by,
      :read_action,
      :description,
      :title,
      :action_parameters,
      :arguments,
      :_meta,
      :ui,
      :result_meta,
      :filterable_fields,
      :sortable_fields,
      :aggregatable_fields,
      annotations: [],
      full_filter_schema?: false,
      compact_field_list?: false,
      output_schema?: false,
      load_strict?: false,
      __spark_metadata__: nil
    ]

    defmodule Argument do
      @moduledoc """
      A struct representing an argument defined in the Tool DSL.
      """
      defstruct [
        :name,
        :type,
        :description,
        :default,
        constraints: [],
        allow_nil?: true,
        __spark_metadata__: nil
      ]

      @doc false
      # Resolves a short type name like `:string` to its module, as Ash does for
      # action arguments, so the input schema can describe the argument.
      def transform(%__MODULE__{type: type, constraints: constraints} = argument) do
        type = Ash.Type.get_type!(type)

        case Ash.Type.init(type, constraints) do
          {:ok, constraints} -> {:ok, %{argument | type: type, constraints: constraints}}
          {:error, error} -> {:error, error}
        end
      end
    end

    def has_meta?(%__MODULE__{_meta: meta})
        when not is_nil(meta) and meta != %{},
        do: true

    def has_meta?(_), do: false

    @doc """
    Resolves the attribute keys used to address a record for update/destroy tools.

    Mirrors the `identity:` tool option so schema generation and execution stay in sync:

      * `false` - no identifier keys (the caller adds no filter / no schema property)
      * `nil` - the resource's primary key (the default)
      * a name - the keys of the named identity
    """
    def identity_keys(_resource, false), do: []

    def identity_keys(resource, nil), do: Ash.Resource.Info.primary_key(resource)

    def identity_keys(resource, name) do
      resource
      |> Ash.Resource.Info.identities()
      |> Enum.find(&(&1.name == name))
      |> case do
        nil ->
          raise ArgumentError,
                "No identity named #{inspect(name)} found on #{inspect(resource)}"

        identity ->
          identity.keys
      end
    end

    @doc false
    # Raises ArgumentError if a field is not usable as a lookup.
    def get_by_fields(resource, get_by) do
      get_by
      |> List.wrap()
      |> Enum.map(fn field_name ->
        case validate_get_by_field(resource, field_name) do
          {:ok, field} -> field
          {:error, message} -> raise ArgumentError, message
        end
      end)
    end

    @doc false
    # `resource` may be a resource module or its Spark.Dsl state, so this can run while the
    # resource itself is being compiled.
    def validate_get_by_field(resource, field_name) do
      case Ash.Resource.Info.field(resource, field_name) do
        %struct{}
        when struct in [
               Ash.Resource.Relationships.BelongsTo,
               Ash.Resource.Relationships.HasOne,
               Ash.Resource.Relationships.HasMany,
               Ash.Resource.Relationships.ManyToMany
             ] ->
          {:error, "cannot `get_by` on the relationship `#{inspect(field_name)}`"}

        %{filterable?: false} ->
          {:error, "`#{inspect(field_name)}` is not filterable, so it cannot be used in `get_by`"}

        nil ->
          {:error,
           "`#{inspect(field_name)}` is not a valid attribute, calculation or aggregate on #{inspect(resource_module(resource))}"}

        field ->
          {:ok, field}
      end
    end

    @query_field_uses %{
      filterable_fields: "filtered on",
      sortable_fields: "sorted on",
      aggregatable_fields: "aggregated"
    }

    @doc false
    # The fields a read tool offers for filtering, sorting or aggregating: every eligible
    # public field, narrowed to `allowed` when the tool sets an allow-list for that use.
    # Raises ArgumentError if `allowed` names a field that is not eligible.
    def query_fields(resource, kind, allowed \\ nil) do
      eligible =
        resource
        |> Ash.Resource.Info.fields(query_field_types(kind))
        |> Enum.filter(&(&1.public? && eligible_query_field?(&1, kind)))

      case allowed do
        nil ->
          eligible

        allowed ->
          Enum.each(allowed, fn field_name ->
            with {:error, message} <- validate_query_field(resource, kind, field_name) do
              raise ArgumentError, message
            end
          end)

          Enum.filter(eligible, &(&1.name in allowed))
      end
    end

    @doc false
    # `resource` may be a resource module or its Spark.Dsl state, so this can run while the
    # resource itself is being compiled.
    def validate_query_field(resource, kind, field_name) do
      use = Map.fetch!(@query_field_uses, kind)

      case Ash.Resource.Info.field(resource, field_name) do
        %struct{} = field
        when struct in [Ash.Resource.Attribute, Ash.Resource.Aggregate, Ash.Resource.Calculation] ->
          cond do
            !field.public? ->
              {:error, "`#{inspect(field_name)}` is not public, so it cannot be #{use}"}

            !eligible_query_field?(field, kind) ->
              {:error, "`#{inspect(field_name)}` cannot be #{use}"}

            true ->
              {:ok, field}
          end

        _ ->
          {:error,
           "`#{inspect(field_name)}` is not a valid attribute, calculation or aggregate on #{inspect(resource_module(resource))}"}
      end
    end

    # Kept in the order each list has always been emitted, so schemas stay byte-identical
    defp query_field_types(:sortable_fields), do: [:attributes, :calculations, :aggregates]
    defp query_field_types(_kind), do: [:attributes, :aggregates, :calculations]

    defp eligible_query_field?(field, :filterable_fields),
      do: field.filterable? && AshAi.OpenApi.filterable_field?(field, nil)

    defp eligible_query_field?(field, :sortable_fields), do: field.sortable?
    defp eligible_query_field?(_field, :aggregatable_fields), do: true

    @all_result_types [:run_query, :count, :exists, :aggregate]

    @doc false
    # `action_parameters` may carry `result_type: [...]` to restrict offered
    # result types, or `:result_type` for all of them. Omitting `:result_type`
    # keeps `:run_query` only, which is always allowed.
    def normalize_action_parameters(nil), do: {@all_result_types, nil}

    def normalize_action_parameters(action_parameters) do
      case List.keyfind(action_parameters, :result_type, 0) do
        {:result_type, types} ->
          {Enum.uniq([:run_query | types]),
           Enum.map(action_parameters, fn
             {:result_type, _types} -> :result_type
             other -> other
           end)}

        nil ->
          if :result_type in action_parameters do
            {@all_result_types, action_parameters}
          else
            {[:run_query], action_parameters}
          end
      end
    end

    defp resource_module(resource) when is_atom(resource), do: resource

    defp resource_module(dsl_state),
      do: Spark.Dsl.Transformer.get_persisted(dsl_state, :module, dsl_state)
  end

  defmodule McpResource do
    @moduledoc """
    An MCP resource to expose via the Model Context Protocol (MCP).

    MCP resources provide LLMs with access to static or dynamic content like UI components,
    data files, or images. Unlike tools which perform actions, resources return content that
    the LLM can read and reference.

    ## Example

    ```elixir
    defmodule MyApp.Blog do
      use Ash.Domain, extensions: [AshAi]

      mcp_resources do
        # Description inherited from :render_card action
        mcp_resource :post_card, "file://ui/post_card.html", Post, :render_card,
          mime_type: "text/html"

        # Custom description overrides action description
        mcp_resource :post_data, "file://data/post.json", Post, :to_json,
          description: "JSON metadata including author, tags, and timestamps",
          mime_type: "application/json"
      end
    end
    ```

    The action is called when an MCP client reads the resource. An action that
    returns `:string` is sent as text and one that returns `:binary` as a base64
    blob, with the resource's MIME type. To choose per read, such as a photo's MIME
    type, set `contents` (see `AshAi.McpResource.Contents`). An action that returns
    `nil` or fails with `Ash.Error.Query.NotFound` is sent as resource not found.

    ## URI templates

    A URI containing `{...}` is an RFC 6570 URI template. It is listed by
    `resources/templates/list` instead of `resources/list`, and each variable is
    passed to the action as the argument of the same name, percent-decoded:

    ```elixir
    mcp_resource :photo, "photos://{id}{?size}", Photo, :get do
      title "Photo"
      contents &MyAppWeb.McpViews.photo/2
    end
    ```

    Supported are `{var}` (one path segment), `{+var}` (may span segments) and a
    trailing `{?var,...}` (optional query variables; a query naming any other key
    doesn't match). A URI matching a resource exactly is read from that resource;
    otherwise templates are tried in the order they're declared. Validate template
    variables like any other input: a client can put anything in them.

    ## Description Behavior

    Resource descriptions default to the action's description. You can provide a custom
    `description` option in the DSL which takes precedence over the action description.
    This helps LLMs understand when to use each resource.
    """
    @type t :: %__MODULE__{
            name: atom(),
            resource: Ash.Resource.t(),
            action: atom() | Ash.Resource.Actions.Action.t(),
            domain: module() | nil,
            title: String.t(),
            description: String.t(),
            uri: String.t(),
            uri_template: AshAi.Mcp.UriTemplate.t() | nil,
            mime_type: String.t() | nil,
            contents: {module(), Keyword.t()} | nil
          }

    defstruct [
      :name,
      :resource,
      :action,
      :domain,
      :title,
      :description,
      :uri,
      :uri_template,
      :mime_type,
      :contents,
      __spark_metadata__: nil
    ]

    @doc false
    def transform(%__MODULE__{uri: uri} = mcp_resource) do
      if AshAi.Mcp.UriTemplate.template?(uri) do
        case AshAi.Mcp.UriTemplate.parse(uri) do
          {:ok, template} -> {:ok, %{mcp_resource | uri_template: template}}
          {:error, message} -> {:error, "Invalid URI template #{inspect(uri)}: #{message}"}
        end
      else
        {:ok, mcp_resource}
      end
    end
  end

  defmodule McpUiResource do
    @moduledoc """
    A UI resource for MCP Apps (Model Context Protocol Apps extension).

    UI resources serve HTML that is rendered in sandboxed iframes by MCP hosts
    (like Claude Desktop). They are linked to tools via `_meta.ui.resourceUri` and provide
    interactive interfaces for tool results.

    ## Example

        mcp_resources do
          mcp_ui_resource :estimates_list, "ui://estimates/list.html",
            html_path: "priv/mcp_apps/estimates.html"

          mcp_ui_resource :dashboard, "ui://dashboard.html",
            html_path: "priv/mcp_apps/dashboard.html",
            csp: [connect_domains: ["api.example.com"]],
            permissions: [camera: true]
        end

    Configure exactly one of `html_path` or `html`. The file at `html_path` is read
    at request time. Alternatively, `html: {MyApp.Widget, :render, []}` invokes an
    MFA at request time. It must return an HTML string or `{:error, message}` with
    a string error message. Request parameters are not passed to the callback.
    Both sources are returned with MIME type `text/html;profile=mcp-app`.

    See [MCP Apps spec](https://modelcontextprotocol.io/specification/2025-11-25).
    """

    @mime_type "text/html;profile=mcp-app"

    @type t :: %__MODULE__{
            name: atom(),
            uri: String.t(),
            html_path: String.t() | nil,
            html: mfa() | nil,
            title: String.t() | nil,
            description: String.t() | nil,
            csp: keyword() | nil,
            permissions: keyword() | nil,
            domain: :auto | String.t() | nil,
            prefers_border: boolean() | nil
          }

    defstruct [
      :name,
      :uri,
      :html_path,
      :html,
      :title,
      :description,
      :csp,
      :permissions,
      :domain,
      :prefers_border,
      __spark_metadata__: nil
    ]

    @doc "Returns the fixed MIME type for MCP App UI resources."
    def mime_type, do: @mime_type

    @doc false
    @spec validate(t()) :: {:ok, t()} | {:error, String.t()}
    def validate(%{html_path: path, html: nil} = resource) when is_binary(path),
      do: {:ok, resource}

    def validate(%{html_path: nil, html: {_, _, _}} = resource), do: {:ok, resource}

    def validate(_resource),
      do: {:error, "Configure exactly one of `html_path` or `html` for an MCP UI resource."}
  end

  defmodule FullText do
    @moduledoc "A section that defines how complex vectorized columns are defined"
    defstruct [
      :used_attributes,
      :text,
      :__identifier__,
      name: :full_text_vector,
      __spark_metadata__: nil
    ]
  end

  defmodule Options do
    @moduledoc false
    use Spark.Options.Validator,
      schema: [
        actions: [
          type:
            {:wrap_list,
             {:tuple, [{:spark, Ash.Resource}, {:or, [{:list, :atom}, {:literal, :*}]}]}},
          doc: """
          A set of {Resource, [:action]} pairs, or `{Resource, :*}` for all actions. Defaults to everything. If `tools` is also set, both are applied as filters.
          """
        ],
        tools: [
          type: {:or, [:boolean, {:wrap_list, :atom}]},
          default: true,
          doc: """
           A list of tool names. If not set. Defaults to everything. If `actions` is also set, both are applied as filters.
          """
        ],
        mcp_resources: [
          type: {:or, [{:wrap_list, :atom}, {:literal, :*}]},
          doc: """
          A list of MCP resource names to expose, or `:*` for all. If not set, defaults to everything.
          """
        ],
        exclude_actions: [
          type: {:wrap_list, {:tuple, [{:spark, Ash.Resource}, :atom]}},
          doc: """
          A set of {Resource, :action} pairs, or `{Resource, :*}` to be excluded from the added actions.
          """
        ],
        actor: [
          type: :any,
          doc: "The actor performing any actions."
        ],
        tenant: [
          type: {:protocol, Ash.ToTenant},
          doc: "The tenant to use for the action."
        ],
        messages: [
          type: {:list, :map},
          default: [],
          doc: """
          Used to provide conversation history.
          """
        ],
        context: [
          type: :map,
          default: %{},
          doc: """
          Context passed to each action invocation.
          """
        ],
        otp_app: [
          type: :atom,
          doc: "If present, allows discovering resource actions automatically."
        ],
        system_prompt: [
          type: {:or, [{:fun, 1}, {:literal, :none}]},
          doc: """
          A function that takes the validated options and returns a system prompt, or `:none`.

          `AshAi.ToolLoop` sends it ahead of the given messages on every model request. It is
          not included in `AshAi.ToolLoop.Result.messages`, so pass it again when continuing a
          conversation from those messages. `AshAi.iex_chat/1` uses a default prompt when this
          is not set.

          You will want to include something like the actor's id if you are chatting as an
          actor.
          """
        ],
        on_tool_start: [
          type: {:fun, 1},
          required: false,
          doc: """
          A callback function that is called when a tool execution starts.

          Receives an `AshAi.ToolStartEvent` struct with the following fields:
          - `:tool_name` - The name of the tool being called
          - `:action` - The action being performed
          - `:resource` - The resource the action is on
          - `:arguments` - The arguments passed to the tool
          - `:actor` - The actor performing the action
          - `:tenant` - The tenant context

          Example:
          ```
          on_tool_start: fn %AshAi.ToolStartEvent{} = event ->
            IO.puts("Starting tool: \#{event.tool_name}")
          end
          ```
          """
        ],
        on_tool_end: [
          type: {:fun, 1},
          required: false,
          doc: """
          A callback function that is called when a tool execution completes.

          Receives an `AshAi.ToolEndEvent` struct with the following fields:
          - `:tool_name` - The name of the tool
          - `:result` - The result of the tool execution (either {:ok, ...} or {:error, ...})

          Example:
          ```
          on_tool_end: fn %AshAi.ToolEndEvent{} = event ->
            IO.puts("Completed tool: \#{event.tool_name}")
          end
          ```

          The callback can also change what the model sees, for example to validate or
          redact a result before it reaches the model, by returning:
          - `{:replace, result}` - use `result` (`{:ok, content, raw}` or `{:error, message}`)
            instead of the tool's result
          - `{:reject, message}` - send `{:error, message}` to the model instead; the loop
            continues, so the model learns why the result was withheld

          Any other return value leaves the result unchanged. See `AshAi.ToolEndEvent`.

          ```
          on_tool_end: fn
            %AshAi.ToolEndEvent{tool_name: "read_secrets", result: {:ok, _, _}} ->
              {:reject, "This result is not available to the assistant."}

            _event ->
              :ok
          end
          ```
          """
        ],
        strict: [
          type: :boolean,
          default: false,
          doc: """
          Whether to use strict schema mode when generating tool parameter schemas.

          When `true`, applies OpenAI-compatible strict schema transformation: all objects get
          `additionalProperties: false`, all properties are included in `required`,
          and optional properties are wrapped in `anyOf: [null, type]`.

          A model then sends `null` for every optional input it doesn't mean to give, and that
          `null` reaches the action (an update writes it).

          When `false` (the default), optional inputs stay optional, `additionalProperties` is
          stripped from the schema (Google Gemini rejects it in function declarations), and no
          `anyOf` null-wrapping is applied.
          """
        ],
        model: [
          type: :any,
          default: "openai:gpt-4o-mini",
          doc: """
          The LLM model specification used by ReqLLM.

          Can be:
          - a string (e.g. `"openai:gpt-4o-mini"`)
          - a tuple accepted by ReqLLM (e.g. `{:anthropic, [id: "claude-sonnet-4-5"]}`)
          - a function returning either format
          """
        ],
        req_llm: [
          type: :atom,
          default: ReqLLM,
          doc: """
          The ReqLLM module to use. Defaults to `ReqLLM`.
          Useful for tests with a mock ReqLLM module.
          """
        ],
        req_llm_opts: [
          type: :keyword_list,
          default: [],
          doc: """
          Additional options passed through to ReqLLM requests.

          AshAi still controls the final `:tools` value used for tool-calling.
          """
        ],
        extra_tools: [
          type: {:list, :any},
          default: [],
          doc: """
          Additional ReqLLM tools to expose alongside AshAi-discovered tools.

          Accepts either:
          - `%ReqLLM.Tool{}`
          - `{%ReqLLM.Tool{}, callback}` where `callback` is `fn args, context -> ... end`
          """
        ],
        max_iterations: [
          type: {:or, [:pos_integer, {:literal, :infinity}]},
          default: 10,
          doc: """
          Maximum number of tool-calling iterations before terminating.

          Set to `:infinity` to disable iteration limits.
          """
        ],
        approve_tool_call: [
          type: {:fun, 2},
          doc: """
          Decides whether a tool call may run. Receives the call
          (`%{id: id, name: name, arguments: args}`) and the tool context, and returns
          `:ok`, `{:deny, reason}`, or `:ask`. `:ask` stops the loop with
          `status: :awaiting_approval`. See "Approvals" in `AshAi.ToolLoop`.
          """
        ],
        queued_messages: [
          type: {:fun, 0},
          doc: """
          Called after each round of tool calls, before the next request: returns
          messages to add to the conversation (for example, what a user sent while the
          loop was working), which the model sees in that request. Return `[]` for none.
          See "Queued messages" in `AshAi.ToolLoop`.
          """
        ],
        approvals: [
          type: {:map, :string, :any},
          default: %{},
          doc: """
          Decisions for the calls of a paused round, as a map from tool call id to
          `:approve` or `{:deny, reason}`. See "Approvals" in `AshAi.ToolLoop`.
          """
        ],
        tool_search: [
          type: {:or, [:boolean, :keyword_list]},
          default: false,
          doc: """
          Defers tools until the model searches for them. `true` or a keyword list of
          options. See `AshAi.ToolSearch`.
          """
        ],
        tool_result_images: [
          type: {:in, [:auto, true, false]},
          default: :auto,
          doc: """
          Whether images in tool results reach the model. `:auto` sends them when the
          model accepts image input and its provider's API carries images in tool
          results, and describes them in text otherwise. `true` always sends them, for a
          provider that accepts them but isn't recognized, and `false` always describes
          them, for example behind a gateway that drops them. See "Images in tool
          results" in `AshAi.ToolLoop`.
          """
        ]
      ]
  end

  @doc """
  Returns ReqLLM tools for the given options.
  """
  def list_tools(opts) when is_list(opts), do: list_tools(Options.validate!(opts))
  def list_tools(opts), do: AshAi.Tools.list(opts)

  @doc """
  Returns `{tools, registry}` for ReqLLM tool-calling flows.
  """
  def build_tools_and_registry(opts) when is_list(opts) do
    opts
    |> Options.validate!()
    |> build_tools_and_registry()
  end

  def build_tools_and_registry(opts), do: AshAi.Tools.build_tools_and_registry(opts)

  if Code.ensure_loaded?(ReqLLM) do
    alias ReqLLM.Context

    @doc """
    Interactive IEx chat loop powered by ReqLLM.
    """
    def iex_chat(opts \\ []) do
      opts =
        Keyword.put_new(opts, :system_prompt, fn _opts ->
          """
          You are a helpful assistant.
          Your purpose is to operate the application on behalf of the user.
          """
        end)

      run_iex_loop([], opts)
    end

    defp run_iex_loop(messages, opts) do
      case AshAi.ToolLoop.run(messages, opts) do
        {:ok, %AshAi.ToolLoop.Result{messages: updated_messages, final_text: final_text}} ->
          if final_text != "" do
            IO.puts(final_text)
          end

          case get_user_message() do
            :eof ->
              :ok

            user_message ->
              run_iex_loop(updated_messages ++ [Context.user(user_message)], opts)
          end

        {:error, error} ->
          raise "Something went wrong:\n #{inspect(error)}"
      end
    end

    defp get_user_message do
      case Mix.shell().prompt("> ") do
        nil -> :eof
        "" -> get_user_message()
        "\n" -> get_user_message()
        message -> message
      end
    end
  else
    def iex_chat(_opts \\ []), do: AshAi.Dependencies.require_req_llm!("`AshAi.iex_chat/1`")
  end

  @doc false

  def exposed_mcp_action_resources(opts) when is_list(opts) do
    exposed_mcp_action_resources(Options.validate!(opts))
  end

  def exposed_mcp_action_resources(opts) do
    opts
    |> resolve_domains()
    |> Enum.flat_map(fn domain ->
      domain
      |> AshAi.Info.mcp_action_resources()
      |> Enum.filter(fn mcp_resource ->
        valid_mcp_resource(mcp_resource, opts.mcp_resources, opts.actions, opts.exclude_actions)
      end)
      |> Enum.map(fn mcp_resource ->
        action = Ash.Resource.Info.action(mcp_resource.resource, mcp_resource.action)

        %{
          mcp_resource
          | domain: domain,
            action: action,
            description: mcp_resource.description || action.description,
            mime_type: mcp_resource.mime_type || default_mime_type(mcp_resource, action)
        }
      end)
    end)
  end

  # With `contents`, each read's items carry their own MIME type
  defp default_mime_type(%McpResource{contents: nil}, %{returns: Ash.Type.Binary}),
    do: "application/octet-stream"

  defp default_mime_type(%McpResource{contents: nil}, _action), do: "text/plain"
  defp default_mime_type(%McpResource{}, _action), do: nil

  @doc false
  def exposed_mcp_ui_resources(opts) when is_list(opts) do
    exposed_mcp_ui_resources(Options.validate!(opts))
  end

  def exposed_mcp_ui_resources(opts) do
    opts
    |> resolve_domains()
    |> Enum.flat_map(fn domain ->
      domain
      |> AshAi.Info.mcp_ui_resources()
      |> Enum.filter(fn ui_resource ->
        case opts.mcp_resources do
          nil -> true
          :* -> true
          [:*] -> true
          [] -> false
          list when is_list(list) -> ui_resource.name in list
        end
      end)
    end)
  end

  defp resolve_domains(opts) do
    if !opts.otp_app and !opts.actions do
      raise "Must specify `otp_app` if you do not specify `actions`"
    end

    if opts.actions do
      opts.actions
      |> Enum.map(fn {resource, _actions} ->
        domain = Ash.Resource.Info.domain(resource)

        if !domain do
          raise "Cannot use an ash resource that does not have a domain"
        end

        domain
      end)
      |> Enum.uniq()
    else
      Application.get_env(opts.otp_app, :ash_domains) || []
    end
  end

  defp valid_mcp_resource(mcp_resource, allowed_mcp_resources, allowed_actions, exclude_actions) do
    # If mcp_resources filter is specified (including empty list), check membership
    passes_mcp_resources_filter =
      case allowed_mcp_resources do
        [:*] -> true
        :* -> true
        nil -> true
        [] -> false
        list when is_list(list) -> Enum.member?(list, mcp_resource.name)
      end

    # Check if actions filter is specified
    passes_actions_filter =
      if allowed_actions && allowed_actions != [] do
        Enum.any?(allowed_actions, fn
          {resource, :*} ->
            mcp_resource.resource == resource

          {resource, actions} when is_list(actions) ->
            mcp_resource.resource == resource && mcp_resource.action in actions
        end)
      else
        true
      end

    # Check if this is in the exclude list
    is_excluded =
      if exclude_actions && exclude_actions != [] do
        Enum.any?(exclude_actions, fn {resource, action} ->
          mcp_resource.resource == resource && mcp_resource.action == action
        end)
      else
        false
      end

    passes_mcp_resources_filter && passes_actions_filter && !is_excluded
  end

  def exposed_tools(opts) when is_list(opts) do
    exposed_tools(Options.validate!(opts))
  end

  def exposed_tools(opts) do
    if opts.tools in [false, []] do
      []
    else
      if opts.actions do
        Enum.flat_map(opts.actions, fn
          {resource, actions} ->
            tools = tools_for_resource(resource)

            if !Enum.any?(tools, fn tool ->
                 actions == :* || tool.action.name in actions
               end) do
              raise "Cannot use an action that is not exposed as a tool"
            end

            if actions == :* do
              tools
            else
              tools
              |> Enum.filter(&(&1.action.name in actions))
            end
        end)
      else
        if !opts.otp_app do
          raise "Must specify `otp_app` if you do not specify `actions`"
        end

        for domain <- Application.get_env(opts.otp_app, :ash_domains) || [],
            tool <- tools_for_domain(domain) do
          tool
        end
      end
    end
    |> Enum.uniq()
    |> then(fn tools ->
      if is_list(opts.exclude_actions) do
        Enum.reject(tools, fn tool ->
          {tool.resource, tool.action.name} in opts.exclude_actions
        end)
      else
        tools
      end
    end)
    |> then(fn tools ->
      case opts.tools do
        true -> tools
        false -> []
        allowed_tools -> Enum.filter(tools, &(&1.name in allowed_tools))
      end
    end)
    |> ensure_unique_exposed_tool_names!()
    |> Enum.filter(
      &can?(
        opts.actor,
        &1.domain,
        &1.resource,
        &1.action,
        opts.tenant
      )
    )
  end

  defp tools_for_domain(domain) do
    domain_tools = attach_tool_runtime_details(AshAi.Info.tools(domain), domain)

    resource_tools =
      domain
      |> Ash.Domain.Info.resources()
      |> Enum.flat_map(fn resource ->
        resource
        |> AshAi.Info.tools()
        |> attach_tool_runtime_details(domain)
      end)

    ensure_unique_tool_names!(domain_tools ++ resource_tools, domain)
  end

  defp tools_for_resource(resource) do
    domain = Ash.Resource.Info.domain(resource)

    if !domain do
      raise "Cannot use an ash resource that does not have a domain"
    end

    domain
    |> tools_for_domain()
    |> Enum.filter(&(&1.resource == resource))
  end

  defp attach_tool_runtime_details(tools, domain) do
    Enum.map(tools, fn tool ->
      %{tool | domain: domain, action: Ash.Resource.Info.action(tool.resource, tool.action)}
    end)
  end

  defp ensure_unique_tool_names!(tools, domain) do
    duplicates =
      tools
      |> Enum.map(& &1.name)
      |> Enum.frequencies()
      |> Enum.filter(fn {_name, count} -> count > 1 end)
      |> Enum.map(fn {name, _count} -> name end)
      |> Enum.sort()

    case duplicates do
      [] ->
        tools

      names ->
        raise ArgumentError, """
        Duplicate tool names found in #{inspect(domain)}: #{Enum.join(names, ", ")}.

        Tool names must be unique per domain across both:
        - domain-level `tools do ... end`
        - resource-level `tools do ... end`
        """
    end
  end

  # Domains compile independently, so names that collide across domains can only
  # be caught once every exposed domain is known
  defp ensure_unique_exposed_tool_names!(tools) do
    duplicates =
      tools
      |> Enum.group_by(& &1.name)
      |> Enum.filter(fn {_name, tools} -> Enum.count(tools) > 1 end)
      |> Enum.sort_by(&elem(&1, 0))

    case duplicates do
      [] ->
        tools

      duplicates ->
        raise ArgumentError, """
        Duplicate tool names found across domains:

        #{Enum.map_join(duplicates, "\n", fn {name, tools} -> "- #{name}: #{Enum.map_join(tools, ", ", &inspect(&1.domain))}" end)}

        Tool names must be unique across every exposed domain. Rename one of the
        tools, or narrow the exposed tools with the `tools` or `exclude_actions` options.
        """
    end
  end

  def has_vectorize_change?(%Ash.Changeset{} = changeset) do
    full_text_attrs =
      AshAi.Info.vectorize(changeset.resource) |> Enum.flat_map(& &1.used_attributes)

    vectorized_attrs =
      AshAi.Info.vectorize_attributes!(changeset.resource)
      |> Enum.map(fn {attr, _} -> attr end)

    Enum.any?(vectorized_attrs ++ full_text_attrs, fn attr ->
      Ash.Changeset.changing_attribute?(changeset, attr)
    end)
  end

  defp can?(actor, domain, resource, action, tenant) do
    if Enum.empty?(Ash.Resource.Info.authorizers(resource)) do
      true
    else
      Ash.can?({resource, action}, actor,
        tenant: tenant,
        domain: domain,
        context: %{private: %{ash_ai_pre_check?: true}},
        maybe_is: true,
        run_queries?: false,
        pre_flight?: false
      )
    end
  rescue
    e ->
      Logger.error("""
      Error raised while checking permissions for #{inspect(resource)}.#{action.name}

      When checking permissions, we check the action using an empty input.
      Your action should be prepared for this.

      For create/update/destroy actions, you may need to add `only_when_valid?: true`
      to the changes, for other things, you may want to check validity of the changeset,
      query or action input.

      #{Exception.format(:error, e, __STACKTRACE__)}
      """)

      false
  end
end
