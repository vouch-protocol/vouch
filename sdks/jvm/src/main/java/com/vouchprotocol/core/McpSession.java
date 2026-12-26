package com.vouchprotocol.core;

import java.util.function.Function;

/**
 * Your MCP connection to one server. Keep one for the whole session: what the
 * server published first is remembered in it.
 */
public final class McpSession {

    /** One tools/call to send. Every text is JSON. */
    public static final class ToolRequest {
        public final String name;
        /** The arguments, exactly as they were signed. */
        public final String arguments;
        /** The _meta, which holds the credential. */
        public final String meta;
        /** The answers to what the tool asked for, on a later round; else null. */
        public final String inputResponses;
        /** The server's requestState, on a later round; else null. */
        public final String requestState;

        ToolRequest(String name, String arguments, String meta, String inputResponses, String requestState) {
            this.name = name;
            this.arguments = arguments;
            this.meta = meta;
            this.inputResponses = inputResponses;
            this.requestState = requestState;
        }
    }

    final Function<String, String> listTools;
    final Function<ToolRequest, String> callTool;
    Function<String, String> answerInput;
    String seen;

    /**
     * @param listTools the result of tools/list for a cursor (null for the first page)
     * @param callTool sends one call and gives its result
     */
    public McpSession(Function<String, String> listTools, Function<ToolRequest, String> callTool) {
        this.listTools = java.util.Objects.requireNonNull(listTools);
        this.callTool = java.util.Objects.requireNonNull(callTool);
    }

    /**
     * On MCP 2.x a tool may ask for more input: {@code answer} takes the
     * inputRequests and gives the inputResponses. Each later round is signed
     * afresh.
     */
    public McpSession answerInput(Function<String, String> answer) {
        answerInput = answer;
        return this;
    }
}
