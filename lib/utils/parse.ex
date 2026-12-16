defmodule EllipticCurve.Utils.Parse do
  @moduledoc false

  # Input reaches the non-bang parsers from untrusted callers, so every failure
  # (raise of any class, throw, exit from a dependency) becomes {:error, exception}.
  def run(parser) do
    {:ok, parser.()}
  rescue
    e -> {:error, e}
  catch
    :throw, thrown -> {:error, %RuntimeError{message: "thrown: " <> inspect(thrown)}}
    :exit, reason -> {:error, %RuntimeError{message: "exit: " <> inspect(reason)}}
  end
end
