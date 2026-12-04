# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAi.ToolActionParametersTest do
  use ExUnit.Case, async: true

  import Plug.{Conn, Test}

  alias AshAi.Mcp.Router
  alias __MODULE__.{BothItem, Domain, PlainItem}

  defmodule PlainItem do
    use Ash.Resource,
      domain: Domain,
      data_layer: Ash.DataLayer.Ets,
      validate_domain_inclusion?: false

    ets do
      private? true
    end

    attributes do
      uuid_primary_key :id
      attribute :name, :string, public?: true
      attribute :price, :integer, public?: true
    end

    actions do
      defaults [:create]
      default_accept [:name, :price]

      read :read do
        primary? true
      end
    end
  end

  defmodule BothItem do
    use Ash.Resource,
      domain: Domain,
      data_layer: Ash.DataLayer.Ets,
      validate_domain_inclusion?: false

    ets do
      private? true
    end

    attributes do
      uuid_primary_key :id
      attribute :name, :string, public?: true
      attribute :price, :integer, public?: true
    end

    actions do
      default_accept [:name, :price]
      defaults [:create]

      read :read do
        primary? true
        pagination offset?: true, keyset?: true, default_limit: 2, max_page_size: 5
      end
    end
  end

  defmodule Domain do
    use Ash.Domain, extensions: [AshAi], validate_config_inclusion?: false

    resources do
      resource PlainItem
      resource BothItem
    end

    tools do
      tool :read_default, PlainItem, :read
      tool :read_query_only, PlainItem, :read, action_parameters: [result_type: [:run_query]]

      tool :read_filter_count, PlainItem, :read,
        action_parameters: [:filter, result_type: [:count]]

      tool :read_filter_only, PlainItem, :read, action_parameters: [:filter]
      tool :read_none, PlainItem, :read, action_parameters: []
      tool :read_both_filter_only, BothItem, :read, action_parameters: [:filter]
    end
  end

  setup do
    for {name, price} <- [{"a", 10}, {"b", 20}, {"c", 30}] do
      Ash.create!(PlainItem, %{name: name, price: price}, domain: Domain)
      Ash.create!(BothItem, %{name: name, price: price}, domain: Domain)
    end

    :ok
  end

  describe "default action_parameters (nil)" do
    test "allows all query controls and result types" do
      assert {:ok, "3", 3} = execute(:read_default, %{"result_type" => "count"})
      assert {:ok, "true", true} = execute(:read_default, %{"result_type" => "exists"})

      assert {:ok, "30", 30} =
               execute(:read_default, %{
                 "result_type" => %{"aggregate" => "max", "field" => "price"}
               })

      assert {:ok, json, _raw} =
               execute(:read_default, %{
                 "filter" => %{"field" => "name", "operator" => "eq", "value" => "b"},
                 "sort" => [%{"field" => "price", "direction" => "asc"}],
                 "limit" => 1,
                 "offset" => 0
               })

      assert [%{"name" => "b"}] = Jason.decode!(json)
    end
  end

  describe "action_parameters: [result_type: [:run_query]]" do
    test "allows implicit and explicit run_query" do
      assert {:ok, json, _raw} = execute(:read_query_only, %{})
      assert length(Jason.decode!(json)) == 3

      assert {:ok, json, _raw} = execute(:read_query_only, %{"result_type" => "run_query"})
      assert length(Jason.decode!(json)) == 3
    end

    test "rejects count, exists, aggregate, and disabled query controls" do
      assert {:error, "Cannot use result_type `count`. Allowed result types: run_query"} =
               execute(:read_query_only, %{"result_type" => "count"})

      assert {:error, "Cannot use result_type `exists`. Allowed result types: run_query"} =
               execute(:read_query_only, %{"result_type" => "exists"})

      assert {:error, "Cannot use result_type `aggregate`. Allowed result types: run_query"} =
               execute(:read_query_only, %{
                 "result_type" => %{"aggregate" => "max", "field" => "price"}
               })

      for param <- [:filter, :sort, :limit, :offset] do
        value =
          case param do
            :filter -> %{"field" => "name", "operator" => "eq", "value" => "a"}
            :sort -> [%{"field" => "name", "direction" => "asc"}]
            :limit -> 1
            :offset -> 1
          end

        expected = "Parameter `#{param}` is not allowed for this tool."

        assert {:error, ^expected} =
                 execute(:read_query_only, %{Atom.to_string(param) => value})
      end
    end
  end

  describe "action_parameters: [:filter, result_type: [:count]]" do
    test "allows filter, run_query, and count while rejecting other controls and modes" do
      assert {:ok, json, _raw} =
               execute(:read_filter_count, %{
                 "filter" => %{"field" => "name", "operator" => "eq", "value" => "a"}
               })

      assert [%{"name" => "a"}] = Jason.decode!(json)
      assert {:ok, "3", 3} = execute(:read_filter_count, %{"result_type" => "count"})

      assert {:error, "Cannot use result_type `exists`. Allowed result types: run_query, count"} =
               execute(:read_filter_count, %{"result_type" => "exists"})

      assert {:error,
              "Cannot use result_type `aggregate`. Allowed result types: run_query, count"} =
               execute(:read_filter_count, %{
                 "result_type" => %{"aggregate" => "sum", "field" => "price"}
               })

      assert {:error, "Parameter `sort` is not allowed for this tool."} =
               execute(:read_filter_count, %{
                 "sort" => [%{"field" => "name", "direction" => "asc"}]
               })

      assert {:error, "Parameter `limit` is not allowed for this tool."} =
               execute(:read_filter_count, %{"limit" => 1})

      assert {:error, "Parameter `offset` is not allowed for this tool."} =
               execute(:read_filter_count, %{"offset" => 1})
    end
  end

  describe "action_parameters omitting :result_type or empty" do
    test "[:filter] allows filter and run_query but rejects other controls and modes" do
      assert {:ok, json, _raw} =
               execute(:read_filter_only, %{
                 "filter" => %{"field" => "name", "operator" => "eq", "value" => "c"}
               })

      assert [%{"name" => "c"}] = Jason.decode!(json)
      assert {:ok, _json, _raw} = execute(:read_filter_only, %{"result_type" => "run_query"})

      assert {:error, "Cannot use result_type `count`. Allowed result types: run_query"} =
               execute(:read_filter_only, %{"result_type" => "count"})

      assert {:error, "Parameter `limit` is not allowed for this tool."} =
               execute(:read_filter_only, %{"limit" => 1})

      assert {:error, "Parameter `sort` is not allowed for this tool."} =
               execute(:read_filter_only, %{
                 "sort" => [%{"field" => "name", "direction" => "asc"}]
               })

      assert {:error, "Parameter `offset` is not allowed for this tool."} =
               execute(:read_filter_only, %{"offset" => 0})
    end

    test "[] allows only run_query and treats explicit nil parameters as omitted" do
      assert {:ok, json, _raw} =
               execute(:read_none, %{
                 "filter" => nil,
                 "sort" => nil,
                 "limit" => nil,
                 "offset" => nil,
                 "result_type" => nil
               })

      assert length(Jason.decode!(json)) == 3

      assert {:error, "Parameter `filter` is not allowed for this tool."} =
               execute(:read_none, %{"filter" => %{}})

      assert {:error, "Cannot use result_type `count`. Allowed result types: run_query"} =
               execute(:read_none, %{"result_type" => "count"})
    end

    test "unrecognized result_type keeps invalid argument error reporting" do
      assert {:error, error} = execute(:read_filter_only, %{"result_type" => "bogus"})
      assert error =~ "run_query"
    end
  end

  describe "paginated reads with restricted action_parameters" do
    test "keeps offset and keyset cursors allowed while rejecting sort, limit, and disabled modes" do
      assert {:ok, json, %Ash.Page.Offset{}} =
               execute(:read_both_filter_only, %{
                 "offset" => 1,
                 "filter" => %{"field" => "price", "operator" => "greater_than", "value" => 10}
               })

      page = Jason.decode!(json)
      assert length(page["results"]) == 1

      assert {:ok, first_json, %Ash.Page.Keyset{}} = execute(:read_both_filter_only, %{})
      end_keyset = Jason.decode!(first_json)["end_keyset"]

      assert {:ok, second_json, %Ash.Page.Keyset{}} =
               execute(:read_both_filter_only, %{"after" => end_keyset})

      assert length(Jason.decode!(second_json)["results"]) == 1

      assert {:error, "Parameter `limit` is not allowed for this tool."} =
               execute(:read_both_filter_only, %{"limit" => 1})

      assert {:error, "Parameter `sort` is not allowed for this tool."} =
               execute(:read_both_filter_only, %{
                 "sort" => [%{"field" => "name", "direction" => "asc"}]
               })

      assert {:error, "Cannot use result_type `count`. Allowed result types: run_query"} =
               execute(:read_both_filter_only, %{"result_type" => "count"})
    end
  end

  describe "MCP Router enforcement" do
    test "returns isError true when a client calls a disabled result_type or parameter" do
      opts = [actions: [{PlainItem, [:read]}], tools: [:read_query_only], otp_app: :ash_ai]

      init =
        conn(:post, "/", %{
          "jsonrpc" => "2.0",
          "id" => "init",
          "method" => "initialize",
          "params" => %{
            "protocolVersion" => "2025-11-25",
            "capabilities" => %{},
            "clientInfo" => %{"name" => "test_client", "version" => "1.0.0"}
          }
        })
        |> Router.call(opts)

      session_id = init |> get_resp_header("mcp-session-id") |> hd()

      count_resp =
        conn(:post, "/", %{
          "jsonrpc" => "2.0",
          "id" => "call_count",
          "method" => "tools/call",
          "params" => %{
            "name" => "read_query_only",
            "arguments" => %{"result_type" => "count"}
          }
        })
        |> put_req_header("mcp-session-id", session_id)
        |> Router.call(opts)

      assert count_resp.status == 200
      count_body = Jason.decode!(count_resp.resp_body)

      assert %{
               "result" => %{
                 "isError" => true,
                 "content" => [
                   %{"text" => "Cannot use result_type `count`. Allowed result types: run_query"}
                 ]
               }
             } = count_body

      limit_resp =
        conn(:post, "/", %{
          "jsonrpc" => "2.0",
          "id" => "call_limit",
          "method" => "tools/call",
          "params" => %{
            "name" => "read_query_only",
            "arguments" => %{"limit" => 2}
          }
        })
        |> put_req_header("mcp-session-id", session_id)
        |> Router.call(opts)

      assert limit_resp.status == 200
      limit_body = Jason.decode!(limit_resp.resp_body)

      assert %{
               "result" => %{
                 "isError" => true,
                 "content" => [%{"text" => "Parameter `limit` is not allowed for this tool."}]
               }
             } = limit_body
    end
  end

  defp tool(name) do
    [actions: [{PlainItem, :*}, {BothItem, :*}], tools: [name]]
    |> AshAi.exposed_tools()
    |> hd()
  end

  defp execute(name, arguments), do: name |> tool() |> AshAi.Tools.execute(arguments, %{})
end
