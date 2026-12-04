import { httpClient } from "./httpClient";
import { mockClient } from "./mockClient";
import type { FirewallClient } from "./types";

const useMock = import.meta.env.VITE_USE_MOCK !== "false";

export const firewallClient: FirewallClient = useMock ? mockClient : httpClient;
export { useMock };
export type { FirewallClient, GateEvent } from "./types";
