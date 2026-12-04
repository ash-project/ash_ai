<!--
SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>

SPDX-License-Identifier: MIT
-->

# Ash AI
<img src="https://github.com/ash-project/ash_ai/blob/main/logos/ash_ai.png?raw=true" alt="Logo" width="300"/>

[![DeepWiki](https://img.shields.io/badge/DeepWiki-ash--project%2Fash__ai-blue.svg?logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACwAAAAyCAYAAAAnWDnqAAAAAXNSR0IArs4c6QAAA05JREFUaEPtmUtyEzEQhtWTQyQLHNak2AB7ZnyXZMEjXMGeK/AIi+QuHrMnbChYY7MIh8g01fJoopFb0uhhEqqcbWTp06/uv1saEDv4O3n3dV60RfP947Mm9/SQc0ICFQgzfc4CYZoTPAswgSJCCUJUnAAoRHOAUOcATwbmVLWdGoH//PB8mnKqScAhsD0kYP3j/Yt5LPQe2KvcXmGvRHcDnpxfL2zOYJ1mFwrryWTz0advv1Ut4CJgf5uhDuDj5eUcAUoahrdY/56ebRWeraTjMt/00Sh3UDtjgHtQNHwcRGOC98BJEAEymycmYcWwOprTgcB6VZ5JK5TAJ+fXGLBm3FDAmn6oPPjR4rKCAoJCal2eAiQp2x0vxTPB3ALO2CRkwmDy5WohzBDwSEFKRwPbknEggCPB/imwrycgxX2NzoMCHhPkDwqYMr9tRcP5qNrMZHkVnOjRMWwLCcr8ohBVb1OMjxLwGCvjTikrsBOiA6fNyCrm8V1rP93iVPpwaE+gO0SsWmPiXB+jikdf6SizrT5qKasx5j8ABbHpFTx+vFXp9EnYQmLx02h1QTTrl6eDqxLnGjporxl3NL3agEvXdT0WmEost648sQOYAeJS9Q7bfUVoMGnjo4AZdUMQku50McDcMWcBPvr0SzbTAFDfvJqwLzgxwATnCgnp4wDl6Aa+Ax283gghmj+vj7feE2KBBRMW3FzOpLOADl0Isb5587h/U4gGvkt5v60Z1VLG8BhYjbzRwyQZemwAd6cCR5/XFWLYZRIMpX39AR0tjaGGiGzLVyhse5C9RKC6ai42ppWPKiBagOvaYk8lO7DajerabOZP46Lby5wKjw1HCRx7p9sVMOWGzb/vA1hwiWc6jm3MvQDTogQkiqIhJV0nBQBTU+3okKCFDy9WwferkHjtxib7t3xIUQtHxnIwtx4mpg26/HfwVNVDb4oI9RHmx5WGelRVlrtiw43zboCLaxv46AZeB3IlTkwouebTr1y2NjSpHz68WNFjHvupy3q8TFn3Hos2IAk4Ju5dCo8B3wP7VPr/FGaKiG+T+v+TQqIrOqMTL1VdWV1DdmcbO8KXBz6esmYWYKPwDL5b5FA1a0hwapHiom0r/cKaoqr+27/XcrS5UwSMbQAAAABJRU5ErkJggg==)](https://deepwiki.com/ash-project/ash_ai)
![Elixir CI](https://github.com/ash-project/ash_ai/workflows/CI/badge.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Hex version badge](https://img.shields.io/hexpm/v/ash_ai.svg)](https://hex.pm/packages/ash_ai)
[![Hexdocs badge](https://img.shields.io/badge/docs-hexdocs-purple)](https://hexdocs.pm/ash_ai)
[![REUSE status](https://api.reuse.software/badge/github.com/ash-project/ash_ai)](https://api.reuse.software/info/github.com/ash-project/ash_ai)


## Installation

<!-- tabs-open -->

### With Igniter

You can install `AshAi` using igniter. For example:
```sh
mix igniter.install ash_ai
```

The installer also adds `req_llm`, which powers every feature that calls an LLM.
If you only want to serve tools over MCP, pass `--no-req-llm` to skip it.

### Manually

Add `AshAi` to your list of dependencies:

```elixir
def deps do
  [
    {:ash_ai, "~> 1.0"},
    # Optional: required for prompt-backed and evaluation actions, `AshAi.ToolLoop`,
    # `mix ash_ai.gen.chat` and ReqLLM embeddings. Not needed for MCP only.
    {:req_llm, "~> 1.24"}
  ]
end
```

<!-- tabs-close -->


## MCP (Model Context Protocol) Server

Both the dev & production MCP servers can be installed with

`mix ash_ai.gen.mcp`

### Dev MCP Server

To install the dev MCP server, add the `AshAi.Mcp.Dev` plug to your
endpoint module, in the `code_reloading?` block. By default the
mcp server will be available under `http://localhost:4000/ash_ai/mcp`.



```elixir
  if code_reloading? do
    socket "/phoenix/live_reload/socket", Phoenix.LiveReloader.Socket

    plug AshAi.Mcp.Dev,
      otp_app: :your_app
```

We are still experimenting to see what tools (if any) are useful while developing with agents.

Other packages can add tools to the dev server. Pass Ash domains that use the `AshAi`
extension as `dev_tool_domains`, and the tools declared in their `tools do` sections are
served alongside the built-in ones:

```elixir
    plug AshAi.Mcp.Dev,
      otp_app: :your_app,
      dev_tool_domains: [SomePackage.DevTools]
```

### Production MCP Server

AshAi provides a pre-built MCP server that can be used to expose your tool definitions to an MCP client (typically some kind of IDE, or Claude Desktop for example).

The server supports MCP protocol versions `2026-07-28`, `2025-11-25`, `2025-06-18`, and `2025-03-26`.

#### Roadmap

- Implement sessions, and provide a session id context to tools (this code is just commented out, and can be uncommented, just needs timeout logic for inactive sesions)

#### Installation

##### Authentication

You have two options for authenticating requests to the MCP server. Pick based
on who your clients are:

- **OAuth 2.1** — the right choice for "remote" MCP clients that self-register
  and run the standard OAuth flow (Claude.ai connectors, ChatGPT Apps SDK, IDEs
  with OAuth support, etc.). Use [`ash_authentication_oauth2_server`](https://hexdocs.pm/ash_authentication_oauth2_server),
  which provides a full OAuth 2.1 authorization server (PKCE, dynamic client
  registration, discovery metadata) designed specifically to host MCP servers.
- **API keys** — the quickest way to value when your clients are configured by
  hand with a static credential (local IDE setups, scripts, internal tools).

###### Option 1: OAuth 2.1 (recommended for remote MCP clients)

Install the OAuth server:

```bash
mix igniter.install ash_authentication_oauth2_server
```

This scaffolds the OAuth resources, wires them into your `Accounts` domain, and
generates an `Oauth2Server` config module. Follow the post-install notice to
mount the OAuth routes (`oauth2_server_consent_routes` and
`oauth2_server_protocol_routes`) in your router.

> #### Dynamic client registration {: .tip}
>
> Remote MCP clients (Claude.ai, ChatGPT, etc.) self-register, so they need
> dynamic client registration. This is the default when using the installer,
> but if you install it manually, make sure to set `dcr_enabled?: true` on 
> your `Oauth2Server` config module — see the `ash_authentication_oauth2_server` 
> docs.

Then create a pipeline for `:mcp` that validates bearer tokens with the
`BearerPlug`:

```elixir
pipeline :mcp do
  plug AshAuthentication.Phoenix.Oauth2Server.BearerPlug,
    oauth2_server: YourApp.Oauth2Server,
    # Use `required?: false` to allow unauthenticated
    # users to connect, for example if some tools
    # are publicly accessible.
    required?: true
end
```

The plug loads the user from the token's `sub` claim and sets it as the conn's
actor, so your tools run with the authenticated user just like any other Ash
request. The verified JWT claims (including granted scopes) are available on
`conn.assigns.oauth_claims` if you want to gate tools on scopes — see the
`AshAuthentication.Phoenix.Oauth2Server.BearerPlug` docs for the patterns.

###### Option 2: API keys

If your clients are configured by hand with a static credential, the `api_key`
strategy is the quickest way to value.

If you haven't installed `AshAuthentication` yet, install it like so: `mix igniter.install ash_authentication --auth-strategy api_key`.
If its already been installed, and you haven't set up API keys, use `mix ash_authentication.add_strategy api_key`.

Then, create a separate pipeline for `:mcp`, and add the api key plug to it:

```elixir
pipeline :mcp do
  plug AshAuthentication.Strategy.ApiKey.Plug,
    resource: YourApp.Accounts.User,
    # Use `required?: false` to allow unauthenticated
    # users to connect, for example if some tools
    # are publicly accessible.
    required?: false
end
```

##### Add the MCP server to your router

```elixir
scope "/mcp" do
  pipe_through :mcp

  forward "/", AshAi.Mcp.Router,
    tools: [
      :list,
      :of,
      :tools
    ],
    otp_app: :my_app
end
```

## `mix ash_ai.gen.chat`

This is a new and experimental tool to generate a chat feature for your Ash & Phoenix application. It is backed by `ash_oban` and `ash_postgres`, using `pub_sub` to stream messages to the client. Generated responders use `AshAi.ToolLoop.stream/2` (ReqLLM streaming) for incremental response updates. This is primarily a tool to get started with chat features and is by no means intended to handle every case you can come up with.

To get started:
```
mix ash_ai.gen.chat --live
```

The `--live` flag indicates that you wish to generate liveviews in addition to the chat resources.

It requires a `user` resource to exist. If your `user` resource is not called `<YourApp>.Accounts.User`, provide a custom user resource with the `--user`
flag.

To try it out from scratch:

```sh
mix igniter.new my_app \
  --with phx.new \
  --install ash,ash_postgres,ash_phoenix \
  --install ash_authentication,ash_authentication_phoenix,ash_oban \
  --install ash_ai@github:ash-project/ash_ai \
  --auth-strategy password
```

and then run:

```sh
mix ash_ai.gen.chat --live
```

### Specify your LLM API key

By default, it uses OpenAI as the LLM provider, so set your API key as an environment variable (for example, `OPENAI_API_KEY=sk-...`).

### Ensure you have Tailwind and DaisyUI

The Chat UI liveview templates assume you have Tailwind and DaisyUI installed for styling purposes. DaisyUI is included in Phoenix 1.8 and later but if you generated your Phoenix app pre-1.8 then [install DaisyUI](https://daisyui.com/docs/install/).

### Access the chat route

You can then start your server and visit `http://localhost:4000/chat` to see the chat feature in action. You will be prompted to register first and sign in the first time.

### Tool call/result UI extraction

Generated `ChatLive` and `ChatComponent` modules call `AshAi.ChatUI.Tools.extract/1` to normalize tool call and tool result data.

If you need custom behavior, override the seam in the generated module:

```elixir
@chat_ui_tools MyApp.ChatUITools
```

### Register tools for the chatbot

Generated chat domains include two starter tools out of the box:
- `:chat_list_conversations`
- `:chat_message_history`

These are useful for validating tool calling quickly. For real app behavior, add domain-specific tools (see below).

## Expose actions as tool calls

```elixir
defmodule MyApp.Blog do
  use Ash.Domain, extensions: [AshAi]

  tools do
    tool :read_posts, MyApp.Blog.Post, :read
    tool :get_post_by_id, MyApp.Blog.Post, :read, get_by: :id
    tool :create_post, MyApp.Blog.Post, :create
    tool :publish_post, MyApp.Blog.Post, :publish
    tool :read_comments, MyApp.Blog.Comment, :read
  end
end
```

Expose these actions as tools. Use `AshAi.build_tools_and_registry/1` to get ReqLLM tools and callbacks,
or use `AshAi.ToolLoop.run/2` / `AshAi.ToolLoop.stream/2` to execute the full model + tool loop.

You can also define tools directly on a resource using the 2-argument shorthand:

```elixir
defmodule MyApp.Blog.Post do
  use Ash.Resource, extensions: [AshAi]

  tools do
    tool :read_posts, :read
    tool :get_post_by_slug, :read, get_by: :slug
    tool :create_post, :create
  end
end
```

This shorthand expands to the same tool definition as `tool :name, MyApp.Blog.Post, :action`.

When discovering tools with `AshAi.exposed_tools/1` and `actions: [{Resource, ...}]`, AshAi includes:
- tools defined on the domain for that resource
- tools defined directly on the resource

For migration guidance around `extra_tools`, `req_llm_opts`, and legacy adapter mapping, see [LangChain to ReqLLM Migration Guide](https://github.com/ash-project/ash_ai/blob/main/documentation/topics/langchain-to-reqllm-migration.md).

## Expose content as MCP resources

MCP resources provide LLMs with access to static or dynamic content like UI components, data files, or images. Unlike tools which perform actions, resources return content that the LLM can read and reference.

```elixir
defmodule MyApp.Blog do
  use Ash.Domain, extensions: [AshAi]

  mcp_resources do
    # Return HTML UI for a post
    # Description is inherited from the :render_card action
    mcp_resource :post_card, "file://ui/post_card.html", Post, :render_card do
      mime_type "text/html"
    end

    # Return JSON data with custom description
    mcp_resource :post_metadata, "file://data/post.json", Post, :metadata do
      description "Metadata about the post including author and tags"
      mime_type "application/json"
    end
  end
end
```

Resources are exposed via the MCP server at `/mcp` and can be accessed by MCP-compatible clients. The action is called when the resource is read, and its return value is sent to the LLM.

**Description Behavior**: Resource descriptions default to the action's description. You can override this by providing a `description` option in the DSL, which takes precedence.

### Resource templates and binary contents

A URI containing `{...}` is an [RFC 6570](https://datatracker.ietf.org/doc/html/rfc6570) URI template. Templated resources are listed by `resources/templates/list`, and each template variable is passed to the action as the argument with the same name. Templates support `{var}` (one path segment), `{+var}` (which can span segments), and a trailing `{?var,...}` (optional query parameters). Variables are client input, so validate them like any other argument.

An action that returns `:binary` is sent as a base64 blob. When the MIME type varies per read, as it does for photos, set `contents` to build the result yourself:

```elixir
mcp_resources do
  # photos://42?size=thumb reads the :get action with id: "42", size: "thumb"
  mcp_resource :photo, "photos://{id}{?size}", Photo, :get do
    title "Photo"
    contents &MyAppWeb.McpViews.photo/2
  end
end

# in MyAppWeb.McpViews
def photo(%Photo{} = photo, _context) do
  AshAi.McpResource.Contents.blob(MyApp.Storage.read!(photo.key), mime_type: photo.mime_type)
end
```

A resource whose action returns `nil` or fails with `Ash.Error.Query.NotFound` is reported as not found. See `AshAi.McpResource` and `AshAi.McpResource.Contents` for the details.

### Tool titles and annotations

MCP clients decide from a tool's annotations whether to ask the person before calling it and how to present it. Give each tool a `title` and the hints that apply (`read_only_hint`, `destructive_hint`, `idempotent_hint`, `open_world_hint`, the specification's names in snake case). Only the hints you set are sent; the client applies its own defaults to the rest. Per the MCP specification they are hints, not security guarantees.

`annotations` also takes a `title`, sent as `annotations.title`. The specification has clients show the top-level `title` first and fall back to `annotations.title`, which older clients and some directories read instead. Nothing is copied between the two: each is sent only when you set it.

```elixir
tools do
  tool :list_posts, MyApp.Blog.Post, :read,
    title: "List posts",
    annotations: [read_only_hint: true]

  tool :delete_post, MyApp.Blog.Post, :destroy,
    title: "Delete post",
    annotations: [destructive_hint: true, idempotent_hint: true]

  tool :search_web, MyApp.Search, :search,
    title: "Search the web",
    annotations: [read_only_hint: true, open_world_hint: true]
end
```

### Tool Data Access

**Important**: Tools have different access levels for different operations:
- **Filtering/Sorting/Aggregation**: Only public attributes (`public?: true`) can be used
- **Single-record lookup**: Use `get_by` on read tools to look up one record by filterable fields
- **Finding the record to change**: Update and destroy tools find their record through the primary read action. Use `read_action` to find it through another read action, whose filters and policies then apply
- **Arguments**: Only public action arguments are exposed
- **Response data**: Public attributes are returned by default
- **Loading data**: Use the `load` option to include relationships, calculations, or additional attributes (including private ones) in responses

Example:
```elixir
tools do
  # Returns only public attributes
  tool :read_posts, MyApp.Blog.Post, :read

  # Returns one post by ID instead of a list of results
  tool :get_post_by_id, MyApp.Blog.Post, :read, get_by: :id

  # Returns public attributes AND loaded relationships/calculations
  # Note: loaded fields can include private attributes
  tool :read_posts_with_details, MyApp.Blog.Post, :read,
    load: [:author, :comment_count, :internal_notes]
end
```

Key distinction:
- Private attributes cannot be used for filtering, sorting, or aggregation
- Private attributes CAN be included in responses when using the `load` option
- The `load` option is primarily for loading relationships and calculations, but also makes any loaded attributes (including private ones) visible

### Custom Types in Tool Inputs

ash_ai builds each tool's input schema from the action's attribute and argument types. A custom `Ash.Type` it doesn't know is described as `{}` (any value). To describe it, implement `AshAi.Type`:

```elixir
defmodule MyApp.Condition do
  use Ash.Type
  @behaviour AshAi.Type

  # The schema used wherever the type appears
  @impl AshAi.Type
  def ai_json_schema(_constraints), do: %{"$ref" => "#/$defs/Condition"}

  # Optional: named definitions the schema references, such as itself
  @impl AshAi.Type
  def ai_json_schema_defs(_constraints) do
    %{
      "Condition" => %{
        "anyOf" => [
          %{
            "type" => "object",
            "properties" => %{
              "all" => %{"type" => "array", "items" => %{"$ref" => "#/$defs/Condition"}}
            }
          },
          %{
            "type" => "object",
            "properties" => %{"key" => %{"type" => "string"}, "eq" => %{}}
          }
        ]
      }
    }
  end

  # ... the rest of the Ash.Type callbacks
end
```

The schema is also used inside arrays, maps, unions, embedded resources and `Ash.Type.NewType`s, and for prompt-backed action results. Definitions from all of a tool's inputs are merged by name under the input schema's root `$defs`; two different definitions with the same name raise an error. ash_ai finds them by following each input's type through arrays, NewTypes, embedded resources and `c:Ash.Type.referenced_types/1`, so a custom type that wraps other types should implement `referenced_types/1`.

### Read Tool Results

List-style read tools (those without `get_by`) mirror `Ash.read/2`: when the action has no pagination configured the tool returns a bare array of records, limited by the `limit` argument (default `25`). When the action is paginated, the tool returns a page instead, so the LLM can tell whether more records exist and how to fetch them. Note that the default `read` action created by `defaults [:read]` supports offset and keyset pagination, so tools for it return pages.

Offset pagination (`pagination offset?: true`):

```json
{
  "results": [{"id": "...", "title": "..."}],
  "limit": 25,
  "offset": 0,
  "has_more": true,
  "next_offset": 25
}
```

Keyset pagination (`pagination keyset?: true`) exposes `after`/`before` arguments, and the page carries the cursors to pass to them:

```json
{
  "results": [{"id": "...", "title": "..."}],
  "limit": 25,
  "has_more": true,
  "start_keyset": "g3QAAAAB...",
  "end_keyset": "g3QAAAAB..."
}
```

- `limit` defaults to the action's `default_limit` and is capped at its `max_page_size`.
- `has_more` never costs a second query.
- `next_offset` is `null` on the last page. Pass `end_keyset` as `after` (or `start_keyset` as `before`) to move through keyset pages.
- `count` (the total number of matching records) is included only when the action's pagination is configured with `countable: :by_default`, matching when Ash itself counts automatically. Otherwise the LLM can request `result_type: "count"`.
- Actions supporting both kinds of pagination (including the default `read` action) use keyset pagination by default. Passing a positive `offset` switches that call to offset pagination.

The raw result handed to `on_tool_end` callbacks is the `Ash.Page.Offset` or `Ash.Page.Keyset` struct for paginated actions, and the list of records otherwise. Other result types (`count`, `exists`, and aggregates) and `get_by` tools are unaffected.

### Tool Execution Callbacks

Monitor tool execution in real-time by providing callbacks to `AshAi.ToolLoop.run/2`:

```elixir
AshAi.ToolLoop.run(messages,
  actor: current_user,
  on_tool_start: fn %AshAi.ToolStartEvent{} = event ->
    # event includes: tool_name, action, resource, arguments, actor, tenant
    IO.puts("Starting #{event.tool_name}...")
  end,
  on_tool_end: fn %AshAi.ToolEndEvent{} = event ->
    # event includes: tool_name, result ({:ok, ...} or {:error, ...})
    IO.puts("Completed #{event.tool_name}")
  end
)
```

This is useful for showing progress indicators, logging, metrics collection, or debugging tool execution.

`on_tool_end` can also decide what the model sees. Return `{:replace, result}` to substitute a result (`{:ok, content, raw}` or `{:error, message}`), or `{:reject, message}` to send the model an error instead, for example when a deterministic check or a policy says the result must not reach the model. The loop continues either way. Any other return value leaves the result unchanged, so callbacks that only observe behave as before. A paused tool call cannot be replaced or rejected.

```elixir
on_tool_end: fn
  %AshAi.ToolEndEvent{result: {:ok, content, _raw}} = event ->
    if String.contains?(content, "secret"),
      do: {:reject, "#{event.tool_name} returned data the assistant may not see."},
      else: :ok

  _event ->
    :ok
end
```

## Prompt-backed actions

This allows defining an action, including input and output types, and delegating the
implementation to an LLM. We use structured outputs to ensure that it always returns
the correct data type. We also derive a default prompt from the action description and
action inputs. See `AshAi.Actions.Prompt` for more information.

```elixir
action :analyze_sentiment, :atom do
  constraints one_of: [:positive, :negative]

  description """
  Analyzes the sentiment of a given piece of text to determine if it is overall positive or negative.
  """

  argument :text, :string do
    allow_nil? false
    description "The text for analysis"
  end

  run prompt("openai:gpt-4o",
    # setting `tools: true` allows it to use all exposed tools in your app
    tools: true,
    # alternatively you can restrict it to only a set of tools
    # tools: [:list, :of, :tool, :names]
    # provide an optional prompt, which is an EEx template
    # prompt: "Analyze the sentiment of the following text: <%= @input.arguments.description %>",
    # optional req_llm override for tests
    # req_llm: MyApp.MockReqLLM
  )
end
```

Prompt-backed action options to know:
- `tools:` can be `false`, `true`, or a list of tool names.
- `max_iterations:` defaults to `:infinity` for prompt actions (set an integer to bound tool loops).
- `verbose?: true` enables debug logging for tool loop lifecycle events.
- `response_schema:` takes a JSON Schema map, or `fn input, context -> schema end`, so the output shape can depend on the input. Without `cast_response:` it requires a `:term` or unconstrained `:map` return.
- `cast_response:` takes `fn response, input, context -> value end` to turn the model's decoded result into the action's return type before it is cast.
- Tool loop failures are returned as action errors (with loop reason details) instead of raising runtime exceptions.

### Using Custom Types for Structured Outputs

The action's return type provides the JSON schema automatically. For complex structured outputs, you can use any Ash type:

```elixir
# Example using Ash.TypedStruct
defmodule JobListing do
  use Ash.TypedStruct

  typed_struct do
    field :title, :string, allow_nil?: false
    field :company, :string, allow_nil?: false
    field :location, :string
    field :requirements, {:array, :string}
  end
end

# Use it as the return type for your action
action :parse_job, JobListing do
  argument :raw_content, :string, allow_nil?: false

  run prompt("openai:gpt-4o-mini",
    prompt: "Parse this job listing: <%= @input.arguments.raw_content %>",
    tools: false
  )
end
```

For unconstrained `:map` returns, prompt actions use a permissive map schema (`type: object`) so arbitrary map keys are accepted.

### Setting up ReqLLM

Configure provider keys under `:req_llm` in `runtime.exs`, for example:

```elixir
config :req_llm, openai_api_key: System.fetch_env!("OPENAI_API_KEY")
config :req_llm, anthropic_api_key: System.fetch_env!("ANTHROPIC_API_KEY")
config :req_llm, google_api_key: System.fetch_env!("GOOGLE_API_KEY")
```

### Refusals and fallbacks

Anthropic models can decline a request through their safety classifiers. A refused prompt
action returns an error naming the refusal category rather than a value. To have Anthropic
retry refused requests on another model instead, enable server-side fallbacks through
ReqLLM:

```elixir
run prompt("anthropic:claude-opus-5",
  req_llm_opts: [provider_options: [anthropic_fallbacks: "default"]]
)
```

`"default"` lets Anthropic choose the fallback model by refusal category; a list such as
`[%{model: "claude-opus-4-8"}]` names the models to try in order.

For AshAi-specific model notes:
- [Google Gemini 2.5](/documentation/models/gemini.md)
- [LangChain to ReqLLM Migration Guide](https://github.com/ash-project/ash_ai/blob/main/documentation/topics/langchain-to-reqllm-migration.md)

## Evaluation actions

Evaluation models such as TypeSafe's [Jev](https://docs.typesafe.ai) do not generate text.
They take a `state` and a map of typed questions and return one typed answer per question,
each with a probability distribution and confidence. `evaluate/2` maps an Ash action onto
one such request: the action's arguments are the state, the return type defines the
questions, and the result keeps the full answers rather than a collapsed value.

```elixir
defmodule MyApp.Department do
  use Ash.Type.Enum,
    values: [
      billing: "Payments, invoicing, refunds",
      technical: "Bugs, outages, integrations",
      sales: "Pricing, upgrades, new accounts"
    ]
end

action :triage, AshAi.Evaluate.Judgments do
  argument :ticket, :string, allow_nil?: false

  constraints fields: [
    department: [type: MyApp.Department, description: "Which team should handle `ticket`?"],
    urgent: [type: :boolean, description: "Does `ticket` convey urgency?"],
    frustration: [
      type: AshAi.Evaluate.Score,
      constraints: [levels: ["Calm", "Frustrated but civil", "Very angry"]],
      description: "How frustrated is the customer in `ticket`?"
    ]
  ]

  run evaluate("typesafe:jev-latest")
end
```

```elixir
%{
  department: %AshAi.Evaluate.Choice{value: :technical, confidence: 0.82, probabilities: %{technical: 0.85, billing: 0.08, sales: 0.07}},
  urgent: %AshAi.Evaluate.Noul{probability: 0.92},
  frustration: %AshAi.Evaluate.Score{value: 1.6, level: "Frustrated but civil", confidence: 0.78, probabilities: %{0 => 0.05, 1 => 0.3, 2 => 0.65}}
}
```

The answer types are:

- `AshAi.Evaluate.Choice` - one option from a set. `of:` names an `Ash.Type.Enum` (whose
  value descriptions become the criteria) or `:atom` with `one_of`.
- `AshAi.Evaluate.Noul` - a yes/no question, returning only the probability of yes.
  Threshold it in your code; the right threshold depends on the stakes.
- `AshAi.Evaluate.Score` - a position along ordered, described `levels:`.
- `AshAi.Evaluate.Judgments` - several questions about the same state in one request.
  Fields typed as an enum or `:boolean` expand to Choice or Noul automatically.

Ask every question you might need in one action; extra questions are cheap and run in
parallel. Evaluation actions work as tools and MCP tools like any other generic action.

### Dynamic questions

When the number of questions or their options depend on the input, return
`{:array, answer_type}` and supply the questions at runtime:

```elixir
action :rerank, {:array, AshAi.Evaluate.Score} do
  argument :query, :string, allow_nil?: false
  argument :candidates, {:array, :string}, allow_nil?: false
  constraints items: [levels: ["Irrelevant", "Partially relevant", "Answers the query"]]

  run evaluate("typesafe:jev-latest",
    questions: fn input, _ctx ->
      input.arguments.candidates
      |> Enum.with_index()
      |> Enum.map(fn {_candidate, i} -> "How well does `candidates[#{i}]` answer `query`?" end)
    end
  )
end
```

Each question may also carry its own `criteria`, so the options of a Choice can differ per
question. See `AshAi.Actions.Evaluate` for the full set of options.

### Model metadata

Wrap the return type in `AshAi.Actions.Result` to also receive the model that answered and
token usage. This works for prompt-backed actions too.

```elixir
action :triage, AshAi.Actions.Result do
  argument :ticket, :string, allow_nil?: false

  constraints of: AshAi.Evaluate.Judgments,
              constraints: [fields: [urgent: [type: :boolean, description: "Does `ticket` convey urgency?"]]]

  run evaluate("typesafe:jev-latest")
end
```

### Setting up TypeSafe

Set `TYPESAFE_API_KEY`, or configure it under `:req_llm` in `runtime.exs`:

```elixir
config :req_llm, typesafe_api_key: System.fetch_env!("TYPESAFE_API_KEY")
```

## Vectorization

See `AshPostgres` vector setup for required steps: https://hexdocs.pm/ash_postgres/AshPostgres.Extensions.Vector.html

This extension creates a vector search action, and provides a few different strategies for how to
update the embeddings when needed.

You can have multiple `full_text`s in the case where you want to vectorize multiple groups of columns together, in the
case where you wish to do so, you should specify the `name` of the generated `full_text` column.

```elixir
# in a resource

vectorize do
  full_text do
    text(fn record ->
      """
      Name: #{record.name}
      Biography: #{record.biography}
      """
    end)

    # When used_attributes are defined, embeddings will only be rebuilt when
    # the listed attributes are changed in an update action.
    used_attributes [:name, :biography]
  end

  strategy :after_action
  attributes(name: :vectorized_name, biography: :vectorized_biography)

  # See the section below on defining an embedding model
  embedding_model MyApp.OpenAiEmbeddingModel
end
```

If you are using policies, add a bypass to allow us to update the vector embeddings:

```elixir
bypass action(:ash_ai_update_embeddings) do
  authorize_if AshAi.Checks.ActorIsAshAi
end
```

## Vectorization strategies

Currently there are three strategies to choose from:

- `:after_action` (default) - The embeddings will be updated synchronously on after every create & update action.
- `:ash_oban` - Embeddings will be updated asynchronously through an `ash_oban`-trigger when a record is created and updated.
- `:manual` - The embeddings will not be automatically updated in any way.

### `:after_action`

Will add a global change on the resource, that will run a generated action named `:ash_ai_update_embeddings`
on every update that requires the embeddings to be rebuilt. The `:ash_ai_update_embeddings`-action will be run in the `after_transaction`-phase of any create action and update action that requires the embeddings to be rebuilt.

This will make your app incredibly slow, and is not recommended for any real production usage.

### `:ash_oban`

Requires the `ash_oban`-dependency to be installed, and that the resource in question uses it as an extension, like this:

```elixir
defmodule MyApp.Artist do
  use Ash.Resource, extensions: [AshAi, AshOban]
end
```

Just like the `:after_action`-strategy, this strategy creates an `:ash_ai_update_embeddings` update-action, and adds a global change that will run an `ash_oban`-trigger (also in the `after_transaction`-phase) whenever embeddings need to be rebuilt.

You will have to define this trigger yourself, and then reference it in the `vectorize`-section like this:

```elixir
defmodule MyApp.Artist do
  use Ash.Resource, extensions: [AshAi, AshOban]

  vectorize do
    full_text do
      ...
    end

    strategy :ash_oban
    ash_oban_trigger_name :my_vectorize_trigger (default name is :ash_ai_update_embeddings)
    ...
  end

  oban do
    triggers do
      trigger :my_vectorize_trigger do
        action :ash_ai_update_embeddings
        queue :artist_vectorizer
        worker_read_action :read
        worker_module_name __MODULE__.AshOban.Worker.UpdateEmbeddings
        scheduler_module_name __MODULE__.AshOban.Scheduler.UpdateEmbeddings
        scheduler_cron false # change this to a cron expression if you want to rerun the embedding at specified intervals
        list_tenants MyApp.ListTenants
      end
    end
  end
end
```

You'll also need to create the queue in the Oban config by changing your `config.exs` file.
```elixir
config :my_app, Oban,
  engine: Oban.Engines.Basic,
  notifier: Oban.Notifiers.Postgres,
  queues: [
    default: 10,
    chat_responses: [limit: 10],
    conversations: [limit: 10],
    artist_vectorizer: [limit: 20], #set the limit of concurrent workers
  ],
  repo: MyApp.Repo,
  plugins: [{Oban.Plugins.Cron, []}]
```

The queue defaults to the resources short name plus the name of the trigger. (if you didn't set it through the queue option on the trigger).

### `:manual`

Will not automatically update the embeddings in any way, but will by default generated an update action
named `:ash_ai_update_embeddings` that can be run on demand. If needed, you can also disable the
generation of this action like this:

```elixir
vectorize do
  full_text do
    ...
  end

  strategy :manual
  define_update_action_for_manual_strategy? false
  ...
end
```

### Embedding Models

Embedding models are modules that are in charge of defining what the dimensions
are of a given vector and how to generate one. This example uses `Req` to
generate embeddings using `OpenAi`. To use it, you'd need to install `req`
(`mix igniter.install req`).

```elixir
defmodule Tunez.OpenAIEmbeddingModel do
  use AshAi.EmbeddingModel

  @impl true
  def dimensions(_opts), do: 3072

  @impl true
  def generate(texts, _opts) do
    api_key = System.fetch_env!("OPEN_AI_API_KEY")

    headers = [
      {"Authorization", "Bearer #{api_key}"},
      {"Content-Type", "application/json"}
    ]

    body = %{
      "input" => texts,
      "model" => "text-embedding-3-large"
    }

    response =
      Req.post!("https://api.openai.com/v1/embeddings",
        json: body,
        headers: headers
      )

    case response.status do
      200 ->
        response.body["data"]
        |> Enum.map(fn %{"embedding" => embedding} -> embedding end)
        |> then(&{:ok, &1})

      _status ->
        {:error, response.body}
    end
  end
end
```

Opts can be used to make embedding models that are dynamic depending on the resource, i.e

```elixir
embedding_model {MyApp.OpenAiEmbeddingModel, model: "a-specific-model"}
```

Those opts are available in the `_opts` argument to functions on your embedding model

## Using the vectors

You can use expressions in filters and sorts like `vector_cosine_distance(full_text_vector, ^search_vector)`. For example:

```elixir
read :search do
  argument :query, :string, allow_nil?: false

  prepare before_action(fn query, context ->
    case YourEmbeddingModel.generate([query.arguments.query], []) do
      {:ok, [search_vector]} ->
        Ash.Query.filter(
          query,
          vector_cosine_distance(full_text_vector, ^search_vector) < 0.5
        )
        |> Ash.Query.sort(
          {calc(vector_cosine_distance(full_text_vector, ^search_vector),
             type: :float
           ), :asc}
        )
        |> Ash.Query.limit(10)

      {:error, error} ->
        {:error, error}
    end
  end)
end
```

## Building a Vector Index

If your database stores more than ~10,000 vectors, you may see search performance degrade. You can ameliorate this by building an index on the vector column. Vector indices come at the expense of write speeds and higher resource usage. 

The below example uses an `hnsw` index, which trades higher memory usage and vector build times for faster query speeds. An `ivfflat` index will have different settings, faster build times, lower memory usage, but slower query speeds. Do research and consider the tradeoffs for your use case. 

```elixir
  postgres do
    table "embeddings"
    repo MyApp.Repo

    custom_statements do
      statement :vector_idx do
        up "CREATE INDEX vector_idx ON embeddings USING hnsw (vectorized_body vector_cosine_ops) WITH (m = 16, ef_construction = 64)"
        down "DROP INDEX vector_idx;"
      end
    end
  end
```


# Roadmap

- more action types, like:
  - bulk updates
  - bulk destroys
  - bulk creates.

# How to play with it

1. Setup `ReqLLM` keys (see above)
2. Use `AshAi.ToolLoop.run/2` or `AshAi.iex_chat/1`
3. Run `iex -S mix` and then run `AshAi.iex_chat(otp_app: :my_app)` to chat with your app
4. Build your own chat interface around `AshAi.ToolLoop`

## Contributing 

1. make sure to run `mix test.create && mix test.migrate` to set up locally
1. ensure that `mix check` passes

## Using AshAi.iex_chat

```elixir
defmodule MyApp.ChatBot do
  def iex_chat(actor \\ nil) do
    AshAi.iex_chat(
      actor: actor,
      otp_app: :my_app,
      model: "openai:gpt-4o"
    )
  end
end
```
