# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAi.ToolEndEvent do
  @moduledoc """
  Event data passed to the `on_tool_end` callback used by `AshAi.ToolLoop`.

  Contains the tool name and execution result.

  The callback's return value is ignored unless it is one of:

    * `{:replace, result}` - the model sees `result` instead of the tool's own result.
      `result` must be `{:ok, content, raw}`, where `content` is what the model sees and
      `raw` is the underlying value, or `{:error, message}` with `message` a string.
    * `{:reject, message}` - the model sees `{:error, message}` instead of the tool's
      result, so it learns why the result was withheld and the loop continues.
      `message` must be a string.

  Any other return value leaves the result unchanged, so callbacks that only observe
  keep working as before. A paused tool call (`{:pause, reason}`) cannot be replaced or
  rejected: the callback still runs, but its return value is ignored.
  """
  @type result :: {:ok, any(), any()} | {:error, String.t()}

  @type t :: %__MODULE__{
          tool_name: String.t(),
          result: result() | {:pause, any()}
        }

  defstruct [:tool_name, :result]

  @doc false
  # Runs the `on_tool_end` callback, if any, and returns the result the model should see.
  @spec apply_callback((t() -> any()) | nil, t()) :: result() | {:pause, any()}
  def apply_callback(nil, %__MODULE__{result: result}), do: result

  def apply_callback(callback, %__MODULE__{result: {:pause, _}} = event)
      when is_function(callback, 1) do
    callback.(event)
    event.result
  end

  def apply_callback(callback, %__MODULE__{} = event) when is_function(callback, 1) do
    case callback.(event) do
      {:replace, {:ok, _content, _raw} = replacement} ->
        replacement

      {:replace, {:error, message} = replacement} when is_binary(message) ->
        replacement

      {:replace, other} ->
        raise ArgumentError,
              "on_tool_end for #{inspect(event.tool_name)} returned {:replace, #{inspect(other)}}; " <>
                "expected {:replace, {:ok, content, raw}} or {:replace, {:error, message}} " <>
                "with a string message"

      {:reject, message} when is_binary(message) ->
        {:error, message}

      {:reject, other} ->
        raise ArgumentError,
              "on_tool_end for #{inspect(event.tool_name)} returned {:reject, #{inspect(other)}}; " <>
                "expected {:reject, message} with a string message"

      _ ->
        event.result
    end
  end
end
