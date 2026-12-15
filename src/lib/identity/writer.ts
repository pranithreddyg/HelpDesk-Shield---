import { applyChange, connect } from "./mock-server.ts";
import type { IdentityWriter } from "./types.ts";

/** Imported only by the action service (a test enforces this). */
export const identityWriter: IdentityWriter = {
  async apply(change, tokenRef) {
    applyChange(connect("write"), change, "shield-action-service", tokenRef);
  },
};
