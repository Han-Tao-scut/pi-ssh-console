/**
 * Interactive secret entry.
 *
 * Values returned here are handed straight to the profile writer or the SSH
 * authentication callback. They are never included in tool parameters,
 * results or details, so they do not enter the model conversation.
 *
 * The TUI path renders a masked field. RPC clients only expose a plain input
 * dialog through the extension UI protocol, so the value is not echoed back to
 * the model but the client controls whether its own display masks it.
 */

export interface SecretPromptContext {
  readonly hasUI: boolean;
  readonly mode: string;
  readonly ui: {
    input(title: string, placeholder?: string): Promise<string | undefined>;
    custom<T>(
      factory: (
        tui: { requestRender(): void },
        theme: unknown,
        keybindings: unknown,
        done: (result: T) => void,
      ) => {
        render(width: number): string[];
        handleInput(data: string): void;
        invalidate(): void;
      },
      options?: { blocked?: { kind: "auth"; message: string } },
    ): Promise<T>;
  };
}

const CANCELLED = "Secret input was cancelled. Nothing was saved.";

function nonEmpty(value: string | undefined, label: string): string {
  if (value === undefined) throw new Error(CANCELLED);
  if (value.length === 0) throw new Error(`${label} must not be empty.`);
  return value;
}

/**
 * Ask for one secret without putting it into the tool call or tool result.
 *
 * TUI mode uses a masked component. RPC mode uses the generic input dialog
 * because the protocol has no secret-input method; that limitation belongs to
 * the client, not the SSH layer.
 */
export async function promptSecret(
  ctx: SecretPromptContext | undefined,
  title: string,
): Promise<string> {
  if (!ctx?.hasUI) {
    throw new Error(
      "This secret must be entered interactively. Run the operation in Pi TUI or Pi Web with UI support.",
    );
  }

  if (ctx.mode === "tui") {
    const { Input } = await import("@earendil-works/pi-tui");
    const value = await ctx.ui.custom<string | undefined>(
      (tui, _theme, _keybindings, done) => {
        const input = new Input();
        let submitted = false;

        input.onSubmit = (entered) => {
          if (submitted || entered.length === 0) return;
          submitted = true;
          done(entered);
        };
        input.onEscape = () => {
          if (submitted) return;
          submitted = true;
          done(undefined);
        };

        return {
          render(width: number) {
            const entered = input.getValue();
            const shown = Math.min(entered.length, Math.max(8, width - 4));
            const mask = "•".repeat(shown) + (entered.length > shown ? "…" : "");
            return [
              title,
              "",
              `> ${mask}`,
              "",
              "Enter to confirm · Esc to cancel",
            ];
          },
          handleInput(data: string) {
            input.handleInput(data);
            tui.requestRender();
          },
          invalidate() {
            input.invalidate();
          },
        };
      },
      { blocked: { kind: "auth", message: title } },
    );
    return nonEmpty(value, title);
  }

  const value = await ctx.ui.input(title, "The value is not added to the conversation");
  return nonEmpty(value, title);
}