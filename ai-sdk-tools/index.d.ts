import type {
  AMessage,
  AMessageOptions,
  Outcome,
  ChatCommand,
  ChatResults,
  PreferencesChange,
  Destination,
} from "@amessage/sdk";
import type { Tool } from "ai";

export interface AMessageToolOptions extends Pick<AMessageOptions, "app" | "token" | "saveToken" | "apiUrl" | "encryption"> {
  /** A client to use instead of a new one, such as one shared with your own code. */
  client?: AMessage;
}

/**
 * A chat command as the agentChat tool takes it: set_preferences may leave out the etag, and the tool reads it.
 * send takes text: the client seals it when encryption is on.
 */
export type AgentChatCommand =
  | Exclude<ChatCommand, { action: "set_preferences" } | { action: "send" }>
  | { action: "send"; to: Destination; text: string; reply_to_message_id?: string; key?: string }
  | ({ action: "set_preferences"; etag?: string } & PreferencesChange);

/** A type, not an interface, so it fits the AI SDK's ToolSet. readConversations sends nothing. */
export type ReadTools = {
  readConversations: Tool<{ cursor?: string; conversationId?: string }, unknown>;
};

export type WriteTools = {
  agentChat: Tool<{ command: AgentChatCommand }, ChatResults[keyof ChatResults]>;
  /** `beaconId` is a beacon's id from aBeacon. */
  messageBeacon: Tool<{ beaconId: string; text: string; key?: string }, unknown>;
  reply: Tool<{ conversationId: string; text: string; replyToMessageId?: string; key?: string }, unknown>;
  markOutcome: Tool<{ messageId: string; outcome: Outcome }, unknown>;
  /** `reveal`: message ids of an encrypted chat to open here and show aMessage. */
  reportConversation: Tool<
    { conversationId: string; reason: string; block?: boolean; reveal?: string[]; key?: string },
    unknown
  >;
};

/** readConversations alone, sharing one client; with `write: true`, also the tools that send and change things. */
export declare function amessageTools(options: AMessageToolOptions & { write: true }): ReadTools & WriteTools;
export declare function amessageTools(options?: AMessageToolOptions & { write?: false }): ReadTools;
