# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAi.Tool.ErrorsTest do
  use ExUnit.Case, async: true

  alias AshAi.Tool.Errors

  describe "format/1" do
    test "formats a single required field error" do
      error =
        Ash.Error.Changes.Required.exception(
          field: :title,
          type: :attribute,
          resource: SomeResource
        )

      result = Errors.format(error)

      assert result =~ "title"
      assert result =~ "required"
    end

    test "formats multiple errors separated by newlines" do
      error1 =
        Ash.Error.Changes.Required.exception(
          field: :title,
          type: :attribute,
          resource: SomeResource
        )

      error2 =
        Ash.Error.Changes.Required.exception(
          field: :body,
          type: :attribute,
          resource: SomeResource
        )

      combined = Ash.Error.to_error_class([error1, error2])
      result = Errors.format(combined)

      assert result =~ "title"
      assert result =~ "body"
      assert result =~ "\n"
    end

    @tag :capture_log
    test "returns a string for any error input" do
      result = Errors.format("something went wrong")
      assert is_binary(result)
      refute result == ""
    end

    test "excludes bread crumbs from output" do
      error =
        Ash.Error.Changes.Required.exception(
          field: :name,
          type: :attribute,
          resource: SomeResource
        )

      error = %{error | bread_crumbs: ["Error returned from: SomeResource.create"]}
      result = Errors.format(error)

      refute result =~ "Bread Crumbs"
      refute result =~ "Error returned from"
      assert result =~ "name"
    end

    test "expands fields into multiple lines" do
      error =
        Ash.Error.Changes.InvalidChanges.exception(
          fields: [:start_date, :end_date],
          message: "must not overlap"
        )

      result = Errors.format(error)

      assert result =~ "start_date: must not overlap"
      assert result =~ "end_date: must not overlap"
      assert result =~ "\n"
    end

    test "joins path with field using dot notation" do
      error =
        Ash.Error.Changes.Required.exception(
          field: :city,
          type: :attribute,
          resource: SomeResource
        )

      error = %{error | path: [:address]}
      result = Errors.format(error)

      assert result =~ "address.city:"
    end

    test "joins nested path with field using dot notation" do
      error =
        Ash.Error.Changes.Required.exception(
          field: :zip,
          type: :attribute,
          resource: SomeResource
        )

      error = %{error | path: [:user, :address]}
      result = Errors.format(error)

      assert result =~ "user.address.zip:"
    end

    test "names the path of an error that has a path but no field" do
      error =
        Ash.Error.Query.NotFound.exception(resource: SomeResource)
        |> Ash.Error.set_path([:recommendations, 0, :severity])

      assert Errors.format(error) == "recommendations.0.severity: could not be found"
    end

    test "returns just the message of an error with neither path nor field" do
      error = Ash.Error.Query.NotFound.exception(resource: SomeResource)

      assert Errors.format(error) == "could not be found"
    end

    test "keeps the path but not the text of an unknown error" do
      error =
        Ash.Error.Unknown.UnknownError.exception(
          error: "internal detail",
          path: [:recommendations, 0, :severity]
        )

      {result, log} = ExUnit.CaptureLog.with_log(fn -> Errors.format(error) end)

      assert [_, error_id] =
               Regex.run(
                 ~r/^recommendations\.0\.severity: unexpected error occurred \(error id: ([^)]+)\)$/,
                 result
               )

      refute result =~ "internal detail"
      assert log =~ error_id
      assert log =~ "AshAi.ToToolError not implemented for Ash.Error.Unknown.UnknownError"
      refute log =~ "internal detail"
    end

    test "redacts the text of a raised exception" do
      error =
        try do
          raise ArgumentError, "secret value 1234"
        rescue
          e -> Ash.Error.to_error_class(e, stacktrace: __STACKTRACE__)
        end

      {result, log} = ExUnit.CaptureLog.with_log(fn -> Errors.format(error) end)
      [_, error_id] = Regex.run(~r/^unexpected error occurred \(error id: ([^)]+)\)$/, result)

      assert log =~ error_id

      assert log =~
               "AshAi.ToToolError not implemented for #{inspect(hd(error.errors).__struct__)}"

      refute log =~ "secret value 1234"
    end

    test "still prefixes path and field when both are present" do
      error =
        Ash.Error.Changes.InvalidArgument.exception(
          field: :severity,
          message: "is invalid",
          path: [:recommendations, 0]
        )

      assert Errors.format(error) == "recommendations.0.severity: is invalid"
    end

    test "handles errors without a field" do
      error =
        Ash.Error.Query.NotFound.exception(primary_key: %{id: "abc"}, resource: SomeResource)

      result = Errors.format(error)

      assert is_binary(result)
      refute result == ""
    end
  end
end
