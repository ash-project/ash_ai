<!--
SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>

SPDX-License-Identifier: MIT
-->

# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](Https://conventionalcommits.org) for commit guidelines.

<!-- changelog -->

## [v1.6.0](https://github.com/ash-project/ash_ai/compare/v1.5.6...v1.6.0) (2026-12-27)




### Features:

* queued_messages for ToolLoop by [@zachdaniel](https://github.com/zachdaniel)

* schema_in_loop and approve_tool_call for prompt actions by [@zachdaniel](https://github.com/zachdaniel)

* let on_tool_end replace or reject a tool result (#281) by [@lukegalea](https://github.com/lukegalea) [(#281)](https://github.com/ash-project/ash_ai/pull/281)

* embedding uses calculation and loads (#277) by Melissard02 [(#277)](https://github.com/ash-project/ash_ai/pull/277)

### Improvements:

* better defaults for `strict` option by [@zachdaniel](https://github.com/zachdaniel)

* let a type describe its own JSON Schema in tool inputs (#276) by [@sebastianseilund](https://github.com/sebastianseilund) [(#276)](https://github.com/ash-project/ash_ai/pull/276)

### Bug Fixes:

* keep filter conditions next to and/or/not (#287) by BBopsCode [(#287)](https://github.com/ash-project/ash_ai/pull/287)

* return tool errors for malformed aggregate result types (#285) by ARAYN7011 [(#285)](https://github.com/ash-project/ash_ai/pull/285)

* return tool errors for malformed read params (#284) by jeffhuen [(#284)](https://github.com/ash-project/ash_ai/pull/284)

* enforce action_parameters at tool execution time (#282) by jeffhuen [(#282)](https://github.com/ash-project/ash_ai/pull/282)

* make optional enums nullable with anyOf in strict schemas by [@zachdaniel](https://github.com/zachdaniel)

* keep annotation keywords when making a strict schema by [@zachdaniel](https://github.com/zachdaniel)

* return string tool results as text, not as a JSON string (#275) by [@sebastianseilund](https://github.com/sebastianseilund) [(#275)](https://github.com/ash-project/ash_ai/pull/275)

## [v1.5.6](https://github.com/ash-project/ash_ai/compare/v1.5.5...v1.5.6) (2026-11-16)




### Bug Fixes:

* pull limit from query by [@zachdaniel](https://github.com/zachdaniel)

## [v1.5.5](https://github.com/ash-project/ash_ai/compare/v1.5.4...v1.5.5) (2026-11-15)




### Improvements:

* add `read_action` option to update and destroy tools by [@sebastianseilund](https://github.com/sebastianseilund) [(#271)](https://github.com/ash-project/ash_ai/pull/271)

### Bug Fixes:

* don't require all keys for embedded attributes by [@zachdaniel](https://github.com/zachdaniel)

* resolve the type of a tool's own arguments by [@sebastianseilund](https://github.com/sebastianseilund) [(#273)](https://github.com/ash-project/ash_ai/pull/273)

* write decimals in normal notation, not scientific by [@sebastianseilund](https://github.com/sebastianseilund) [(#270)](https://github.com/ash-project/ash_ai/pull/270)

## [v1.5.4](https://github.com/ash-project/ash_ai/compare/v1.5.3...v1.5.4) (2026-11-10)




### Improvements:

* add `cast_response` option by [@zachdaniel](https://github.com/zachdaniel)

## [v1.5.3](https://github.com/ash-project/ash_ai/compare/v1.5.2...v1.5.3) (2026-11-10)




### Bug Fixes:

* support custom response schemas for term or map by [@zachdaniel](https://github.com/zachdaniel)

## [v1.5.2](https://github.com/ash-project/ash_ai/compare/v1.5.1...v1.5.2) (2026-11-10)




### Improvements:

* add `tool_definition_transformer` and MCP telemetry by [@zachdaniel](https://github.com/zachdaniel)

## [v1.5.1](https://github.com/ash-project/ash_ai/compare/v1.5.0...v1.5.1) (2026-11-07)




### Bug Fixes:

* send an error id, not the error's text, for tool errors ToToolError doesn't describe (CVE-2026-119613) by [@zachdaniel](https://github.com/zachdaniel)

## [v1.5.0](https://github.com/ash-project/ash_ai/compare/v1.4.1...v1.5.0) (2026-11-02)




### Features:

* opt-in outputSchema for tools with typed results by [@zachdaniel](https://github.com/zachdaniel)

* cursor pagination for tools/list and resources/list by [@zachdaniel](https://github.com/zachdaniel)

* support string length constraints in OpenAPI schema (#261) by Kyushu21 [(#261)](https://github.com/ash-project/ash_ai/pull/261)

### Improvements:

* support MCP resources in the tool loop by [@zachdaniel](https://github.com/zachdaniel)

* URI templates, blobs, and content types on tools by [@zachdaniel](https://github.com/zachdaniel)

* add `result_meta` by [@zachdaniel](https://github.com/zachdaniel)

* support filter/sort/aggregate allowlists by [@zachdaniel](https://github.com/zachdaniel)

* add `compact_field_list?` by [@zachdaniel](https://github.com/zachdaniel)

### Bug Fixes:

* tools: name the path of an error inside an embedded argument by [@Munksgaard](https://github.com/Munksgaard) [(#241)](https://github.com/ash-project/ash_ai/pull/241)

* drop empty enum union members from tool schemas by [@zachdaniel](https://github.com/zachdaniel)

* ensure unique tool names by [@zachdaniel](https://github.com/zachdaniel)

* fill in error vars when building tool error messages by MuhammedEl-Sayed [(#257)](https://github.com/ash-project/ash_ai/pull/257)

## [v1.4.1](https://github.com/ash-project/ash_ai/compare/v1.4.0...v1.4.1) (2026-10-25)




### Bug Fixes:

* support more attribute types by [@zachdaniel](https://github.com/zachdaniel)

* ensure all datetime types get proper open api schema handling by [@zachdaniel](https://github.com/zachdaniel)

* honor strict load request on write actions by [@zachdaniel](https://github.com/zachdaniel)

* require identity in update/destroy tool input by [@zachdaniel](https://github.com/zachdaniel)

## [v1.4.0](https://github.com/ash-project/ash_ai/compare/v1.3.0...v1.4.0) (2026-10-22)




### Features:

* mcp: tool titles, annotations and server icons (#252) by Ryan Winchester [(#252)](https://github.com/ash-project/ash_ai/pull/252)

* add MCP OAuth by [@zachdaniel](https://github.com/zachdaniel)

* add MCP client by [@zachdaniel](https://github.com/zachdaniel)

### Improvements:

* better handling of invalid arguments in prompt-backed actions by [@zachdaniel](https://github.com/zachdaniel)

* let AshAi.Mcp.Dev serve tools from other AshAi domains (#254) by [@lukegalea](https://github.com/lukegalea) [(#254)](https://github.com/ash-project/ash_ai/pull/254)

### Bug Fixes:

* MCP server name uses the otp_app, and the installer's fallback warning shows the plug (#255) by [@lukegalea](https://github.com/lukegalea) [(#255)](https://github.com/ash-project/ash_ai/pull/255)

## [v1.3.0](https://github.com/ash-project/ash_ai/compare/v1.2.0...v1.3.0) (2026-10-19)




### Features:

* add tool search by [@zachdaniel](https://github.com/zachdaniel)

* add tool call approval by [@zachdaniel](https://github.com/zachdaniel)

* rework chat storage model by [@zachdaniel](https://github.com/zachdaniel)

### Bug Fixes:

* keep the tool loop's last message on Anthropic by [@zachdaniel](https://github.com/zachdaniel)

## [v1.2.0](https://github.com/ash-project/ash_ai/compare/v1.1.2...v1.2.0) (2026-10-13)




### Features:

* mcp: support HTML renderers for UI resources (#248) by [@kosciak9](https://github.com/kosciak9) [(#248)](https://github.com/ash-project/ash_ai/pull/248)

## [v1.1.2](https://github.com/ash-project/ash_ai/compare/v1.1.1...v1.1.2) (2026-10-12)




### Improvements:

* fetch req_llm after installer adds dependency (#240) by [@barnabasJ](https://github.com/barnabasJ) [(#240)](https://github.com/ash-project/ash_ai/pull/240)

### Bug Fixes:

* respect system prompt option in ToolLoop.run & stream by [@zachdaniel](https://github.com/zachdaniel)

* report refusals and missing structured output from prompt actions by [@zachdaniel](https://github.com/zachdaniel)

* multiple MCP spec compliance issues and 2025-11-25 revision support (#246) by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: omit null resource descriptions by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: reject malformed JSON-RPC envelopes by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: answer malformed JSON with a -32700 Parse error by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: validate required tools/call and resources/read params by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: send list tool results as structuredContent for 2026-07-28 by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: reject Mcp-Name values that need Base64 encoding by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: omit the id from 2026-07-28 Origin rejections by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: answer DELETE with 405 for every protocol version by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: reject JSON-RPC batches from 2025-06-18 on by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: reject unsupported MCP-Protocol-Version headers with 400 by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* mcp: validate 2026-07-28 headers before params by leonqadirie [(#246)](https://github.com/ash-project/ash_ai/pull/246)

* resolve an aggregate field's own type before folding it, so avg works (#244) by Daniel Gollings [(#244)](https://github.com/ash-project/ash_ai/pull/244)

* Remove legacy MCP protocol version from generated setup (#239) by [@barnabasJ](https://github.com/barnabasJ) [(#239)](https://github.com/ash-project/ash_ai/pull/239)

* properly create json so req_llm's stripping code works by [@zachdaniel](https://github.com/zachdaniel)

## [v1.1.1](https://github.com/ash-project/ash_ai/compare/v1.1.0...v1.1.1) (2026-09-23)




### Bug Fixes:

* handle nilability check for fields w/o type by [@zachdaniel](https://github.com/zachdaniel)

* answer malformed JSON-RPC envelopes with an error instead of raising (#238) by grempe [(#238)](https://github.com/ash-project/ash_ai/pull/238)

* include tagged union discriminators in input schemas (#237) by [@Munksgaard](https://github.com/Munksgaard) [(#237)](https://github.com/ash-project/ash_ai/pull/237)

* stream tool loop content as chunks arrive (#235) by Rodolfo Torres [(#235)](https://github.com/ash-project/ash_ai/pull/235)

## [v1.1.0](https://github.com/ash-project/ash_ai/compare/v1.0.3...v1.1.0) (2026-09-18)




### Features:

* support `jev` style models by [@zachdaniel](https://github.com/zachdaniel)

### Improvements:

* add `AshAi.Actions.Result` type for extracting model metadata by [@zachdaniel](https://github.com/zachdaniel)

* rework read results and inputs for proper pagination by [@zachdaniel](https://github.com/zachdaniel)

### Bug Fixes:

* make the aggregate result_type callable and reject unknown ones cleanly (#232) by Daniel Gollings [(#232)](https://github.com/ash-project/ash_ai/pull/232)

* render Ash.Type.UtcDatetimeUsec and TimeUsec in tool schemas (#231) by Daniel Gollings [(#231)](https://github.com/ash-project/ash_ai/pull/231)

* stop echoing the request body in the Invalid Request message (#234) by grempe [(#234)](https://github.com/ash-project/ash_ai/pull/234)

## [v1.0.3](https://github.com/ash-project/ash_ai/compare/v1.0.2...v1.0.3) (2026-09-08)




### Bug Fixes:

* authorize aggregated fields in the aggregate tool (CVE-2026-78230) by [@zachdaniel](https://github.com/zachdaniel)

## [v1.0.2](https://github.com/ash-project/ash_ai/compare/v1.0.1...v1.0.2) (2026-09-07)




### Bug Fixes:

* require ReqLLM 1.18 for signed thinking (#226) by mikehostetler [(#226)](https://github.com/ash-project/ash_ai/pull/226)

## [v1.0.1](https://github.com/ash-project/ash_ai/compare/v1.0.0...v1.0.1) (2026-09-07)




### Bug Fixes:

* preserve assistant history across tool loop rounds (#225) by mikehostetler [(#225)](https://github.com/ash-project/ash_ai/pull/225)

## [v1.0.0](https://github.com/ash-project/ash_ai/compare/v0.8.2...v1.0.0) (2026-08-30)
### Breaking Changes:

* make req_llm an optional dependency (#224) by [@maennchen](https://github.com/maennchen) [(#224)](https://github.com/ash-project/ash_ai/pull/224)



### Features:

* mcp: publish structured tool outputs (#223) by Rodolfo Torres [(#223)](https://github.com/ash-project/ash_ai/pull/223)

* add get_by argument to tool definitions (#222) by [@maennchen](https://github.com/maennchen) [(#222)](https://github.com/ash-project/ash_ai/pull/222)

* tools: add load_strict? and select tool options by [@zachdaniel](https://github.com/zachdaniel) [(#219)](https://github.com/ash-project/ash_ai/pull/219)

* tools: add load_strict? and select tool options by [@maennchen](https://github.com/maennchen) [(#219)](https://github.com/ash-project/ash_ai/pull/219)

### Bug Fixes:

* generate ownership authorization policies for ash_ai.gen.chat resources by [@zachdaniel](https://github.com/zachdaniel)

* do not leak raw embedding provider errors into user-facing errors (CVE-2026-75760) by [@zachdaniel](https://github.com/zachdaniel)

* reject operator-map values in identity-based tool lookups (CVE-2026-82564) by [@maennchen](https://github.com/maennchen)

* route raised tool errors through the safe formatter, not raw messages (CVE-2026-82580) by [@zachdaniel](https://github.com/zachdaniel)

* terminate the tool loop when no unprocessed tool calls remain (CVE-2026-82579) by [@zachdaniel](https://github.com/zachdaniel)

* reject spoofable Host/X-Forwarded-Proto in MCP origin check (CVE-2026-81315) by [@zachdaniel](https://github.com/zachdaniel)

* don't evaluate runtime prompt content as EEx templates (CVE-2026-77956) by [@zachdaniel](https://github.com/zachdaniel)

* tools: reject a non-object tool `input` with an actionable error by [@zachdaniel](https://github.com/zachdaniel) [(#220)](https://github.com/ash-project/ash_ai/pull/220)

* tools: reject a non-object tool `input` with an actionable error by [@maennchen](https://github.com/maennchen) [(#220)](https://github.com/ash-project/ash_ai/pull/220)

* tools: describe filter errors instead of "unexpected error occurred" by [@zachdaniel](https://github.com/zachdaniel) [(#221)](https://github.com/ash-project/ash_ai/pull/221)

* tools: describe filter errors instead of "unexpected error occurred" by [@maennchen](https://github.com/maennchen) [(#221)](https://github.com/ash-project/ash_ai/pull/221)

* tools: omit fields withheld by field policies by [@damir](https://github.com/damir) [(#218)](https://github.com/ash-project/ash_ai/pull/218)

## [v0.8.2](https://github.com/ash-project/ash_ai/compare/v0.8.1...v0.8.2) (2026-08-03)




### Bug Fixes:

* tools: serialize filtered aggregate results (#217) by chance-portal [(#217)](https://github.com/ash-project/ash_ai/pull/217)

* mcp: harden current transport contract (#215) by chance-portal [(#215)](https://github.com/ash-project/ash_ai/pull/215)

## [v0.8.1](https://github.com/ash-project/ash_ai/compare/v0.8.0...v0.8.1) (2026-07-29)




### Bug Fixes:

* detect more backwards compat scenarios by [@zachdaniel](https://github.com/zachdaniel)

## [v0.8.0](https://github.com/ash-project/ash_ai/compare/v0.7.3...v0.8.0) (2026-07-29)




### Features:

* support protocol version 2026_07_28 by [@zachdaniel](https://github.com/zachdaniel)

## [v0.7.3](https://github.com/ash-project/ash_ai/compare/v0.7.2...v0.7.3) (2026-07-21)




### Bug Fixes:

* don't make union types filterable by [@zachdaniel](https://github.com/zachdaniel)

* tolerate closed connection in MCP send_sse_event/4 by [@SAY-5](https://github.com/SAY-5) [(#214)](https://github.com/ash-project/ash_ai/pull/214)

* adding placeholder pattern match for Attribute{} (#208) by RhettPoole [(#208)](https://github.com/ash-project/ash_ai/pull/208)

## [v0.7.2](https://github.com/ash-project/ash_ai/compare/v0.7.1...v0.7.2) (2026-06-12)




### Bug Fixes:

* always take input from action parameters by [@zachdaniel](https://github.com/zachdaniel)

* honor the `identity:` tool option in update/destroy schemas (#204) by Nick Dichev [(#204)](https://github.com/ash-project/ash_ai/pull/204)

* serialize Union values before JSON encoding in Tools.execute (#202) by [@Munksgaard](https://github.com/Munksgaard) [(#202)](https://github.com/ash-project/ash_ai/pull/202)

### Improvements:

* trim down tool definitions by ~50% by [@zachdaniel](https://github.com/zachdaniel)

* update mdex (#205) by [@leandrocp](https://github.com/leandrocp) [(#205)](https://github.com/ash-project/ash_ai/pull/205)

## [v0.7.1](https://github.com/ash-project/ash_ai/compare/v0.7.0...v0.7.1) (2026-06-01)




### Bug Fixes:

* handle composite types in renderer by [@zachdaniel](https://github.com/zachdaniel)

### Improvements:

* log un-displayable errors by [@zachdaniel](https://github.com/zachdaniel)

## [v0.7.0](https://github.com/ash-project/ash_ai/compare/v0.6.1...v0.7.0) (2026-06-01)




### Features:

* defining tools at the resource level (#187) by 天海 原 / AMAMI Hara [(#187)](https://github.com/ash-project/ash_ai/pull/187)

### Bug Fixes:

* preserve reasoning_content (thinking) in assistant messages (#194) by Senthil [(#194)](https://github.com/ash-project/ash_ai/pull/194)

* return MCP-compatible responses for tool execution failures (#193) by [@sukidhar](https://github.com/sukidhar) [(#193)](https://github.com/ash-project/ash_ai/pull/193)

* invalid_request_error for tool calling with Anthropic models (#192) by Vangelis Tsoumenis [(#192)](https://github.com/ash-project/ash_ai/pull/192)

* Makes sure OpenApi schema required list is sorted (#190) by sezaru [(#190)](https://github.com/ash-project/ash_ai/pull/190)

* open_api_test (#188) by 天海 原 / AMAMI Hara [(#188)](https://github.com/ash-project/ash_ai/pull/188)

### Improvements:

* support server-level instructions in MCP initialization response by [@zachdaniel](https://github.com/zachdaniel)

* surface summed token usage on ToolLoop.Result.usage (#196) by Senthil [(#196)](https://github.com/ash-project/ash_ai/pull/196)

## [v0.6.1](https://github.com/ash-project/ash_ai/compare/v0.6.0...v0.6.1) (2026-04-13)




### Bug Fixes:

* use context in Ash reads in AshAI.Gen.Chat by [@zachdaniel](https://github.com/zachdaniel)

## [v0.6.0](https://github.com/ash-project/ash_ai/compare/v0.5.0...v0.6.0) (2026-04-09)




### Features:

* Hard cutover to ReqLLM: remove LangChain runtime and migrate chat generator (#177) by mikehostetler [(#177)](https://github.com/ash-project/ash_ai/pull/177)

* add mcp_ui_resource for MCP Apps spec (#173) by [@nallwhy](https://github.com/nallwhy) [(#173)](https://github.com/ash-project/ash_ai/pull/173)

### Improvements:

* For `gen.chat` task make all tools available by default (#176) by Kenneth Kostrešević [(#176)](https://github.com/ash-project/ash_ai/pull/176)

* Support --provider, --route and --live-component (#175) by Kenneth Kostrešević [(#175)](https://github.com/ash-project/ash_ai/pull/175)

* add `strict?` option, change how filters behave under it by [@zachdaniel](https://github.com/zachdaniel)

## [v0.5.0](https://github.com/ash-project/ash_ai/compare/v0.4.0...v0.5.0) (2026-01-26)




### Features:

* Add ChatOpenAiResponses support (#163) by sezaru [(#163)](https://github.com/ash-project/ash_ai/pull/163)

* Add ChatOpenAiResponses support by sezaru [(#163)](https://github.com/ash-project/ash_ai/pull/163)

* Use StructuredOutput for ChatOpenAiResponses by sezaru [(#163)](https://github.com/ash-project/ash_ai/pull/163)

* Add support for modifying the chain in prompt (#142) by [@Munksgaard](https://github.com/Munksgaard) [(#142)](https://github.com/ash-project/ash_ai/pull/142)

### Bug Fixes:

* add additionalProperties constraint to input schema (#144) by [@kingdomcoding](https://github.com/kingdomcoding) [(#144)](https://github.com/ash-project/ash_ai/pull/144)

* fix issue with AshOban compiling before AshAi action definition (#148) by Aaron Westbrook [(#148)](https://github.com/ash-project/ash_ai/pull/148)

### Improvements:

* Handle anonymous function in tool load definition (#157) by josh-brainbox [(#157)](https://github.com/ash-project/ash_ai/pull/157)

* add arguments to tools by josh-brainbox [(#157)](https://github.com/ash-project/ash_ai/pull/157)

## [v0.4.0](https://github.com/ash-project/ash_ai/compare/v0.3.0...v0.4.0) (2025-11-23)




### Features:

* Added _meta field to tools MCP (#140) by [@C-Sinclair](https://github.com/C-Sinclair) [(#140)](https://github.com/ash-project/ash_ai/pull/140)

* Add MCP resources support with action descriptions (#138) by [@C-Sinclair](https://github.com/C-Sinclair) [(#138)](https://github.com/ash-project/ash_ai/pull/138)

## [v0.3.0](https://github.com/ash-project/ash_ai/compare/v0.2.14...v0.3.0) (2025-10-28)




### Features:

* langchain 0.4 (#132) by [@barnabasJ](https://github.com/barnabasJ) [(#132)](https://github.com/ash-project/ash_ai/pull/132)

### Bug Fixes:

* turn content into string for chat title by [@barnabasJ](https://github.com/barnabasJ) [(#132)](https://github.com/ash-project/ash_ai/pull/132)

### Improvements:

* update ash_oban to 0.5 by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.14](https://github.com/ash-project/ash_ai/compare/v0.2.13...v0.2.14) (2025-10-16)




### Improvements:

* allow multiple full text definitions in vectorize section (#125) by Abdessabour Moutik [(#125)](https://github.com/ash-project/ash_ai/pull/125)

## [v0.2.13](https://github.com/ash-project/ash_ai/compare/v0.2.12...v0.2.13) (2025-09-27)




### Bug Fixes:

* minor QOL improvement to the redirection to other pages (#120) by Abdessabour Moutik [(#120)](https://github.com/ash-project/ash_ai/pull/120)

* ash_ai.gen.chat to validate text presence in messages (#119) by Daniel Hoelzgen [(#119)](https://github.com/ash-project/ash_ai/pull/119)

* BadMapError when LangChain/MCP calls tools without arguments (#118) by [@matthewsinclair](https://github.com/matthewsinclair) [(#118)](https://github.com/ash-project/ash_ai/pull/118)

### Improvements:

* don't install usage rules as part of installing ash ai by [@zachdaniel](https://github.com/zachdaniel)

* Support LangChain 0.4 (#124) by Arjan Scherpenisse [(#124)](https://github.com/ash-project/ash_ai/pull/124)

## [v0.2.12](https://github.com/ash-project/ash_ai/compare/v0.2.11...v0.2.12) (2025-08-31)




### Bug Fixes:

* pass context option through setup_ash_ai to nested actions (#111) by [@bradleygolden](https://github.com/bradleygolden)

### Improvements:

* don't show input if no inputs to action by [@zachdaniel](https://github.com/zachdaniel)

* add `action_parameters` option by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.11](https://github.com/ash-project/ash_ai/compare/v0.2.10...v0.2.11) (2025-08-21)




### Bug Fixes:

* Respect resource pagination limits (#108) by kik4444

* eliminate chat_live compile warning (#107) by [@andyl](https://github.com/andyl)

* log the action name (#102) by [@barnabasJ](https://github.com/barnabasJ)

### Improvements:

* move permissions check of tools until after appropriate filtering (#104) by [@jgwmaxwell](https://github.com/jgwmaxwell)

* Add default adapter for ChatGoogleAI (#99) by [@mylanconnolly](https://github.com/mylanconnolly)

## [v0.2.10](https://github.com/ash-project/ash_ai/compare/v0.2.9...v0.2.10) (2025-08-07)




### Bug Fixes:

* log the action name (#102) by [@barnabasJ](https://github.com/barnabasJ)

### Improvements:

* move permissions check of tools until after appropriate filtering (#104) by [@jgwmaxwell](https://github.com/jgwmaxwell)

* Add default adapter for ChatGoogleAI (#99) by [@mylanconnolly](https://github.com/mylanconnolly)

## [v0.2.9](https://github.com/ash-project/ash_ai/compare/v0.2.8...v0.2.9) (2025-07-22)




### Improvements:

* mark all fields as required by [@zachdaniel](https://github.com/zachdaniel)

* handle number constraints by [@zachdaniel](https://github.com/zachdaniel)

* Add on_tool_start and on_tool_end callbacks (#96) by [@bradleygolden](https://github.com/bradleygolden)

## [v0.2.8](https://github.com/ash-project/ash_ai/compare/v0.2.7...v0.2.8) (2025-07-17)




### Improvements:

* add typed struct example to usage rules & docs by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.7](https://github.com/ash-project/ash_ai/compare/v0.2.6...v0.2.7) (2025-07-17)




### Bug Fixes:

* separate custom_context from llm initialization in ash_ai.gen.chat (#88) by [@germanbottosur](https://github.com/germanbottosur)

## [v0.2.6](https://github.com/ash-project/ash_ai/compare/v0.2.5...v0.2.6) (2025-07-05)




### Bug Fixes:

* handle missing user module more gracefully by [@zachdaniel](https://github.com/zachdaniel)

* properly install usage rules by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.5](https://github.com/ash-project/ash_ai/compare/v0.2.4...v0.2.5) (2025-07-03)




### Improvements:

* support sub rules in usage rules tools by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.4](https://github.com/ash-project/ash_ai/compare/v0.2.3...v0.2.4) (2025-07-02)




### Bug Fixes:

* allow for a custom json_processor (#80) by [@TwistingTwists](https://github.com/TwistingTwists)

* changed chat-live message history order before adding it to langchain (#78) by srmico

* crash with embedded resource (#77) by [@nallwhy](https://github.com/nallwhy)

### Improvements:

* add documentation for tool private attribute behavior (#81) by marot

* add documentation for tool private attribute behavior by marot

* install usage rules better by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.3](https://github.com/ash-project/ash_ai/compare/v0.2.2...v0.2.3) (2025-06-25)




### Bug Fixes:

* unsafe usage in mdex (#73) by [@TwistingTwists](https://github.com/TwistingTwists)

### Improvements:

* update usage rules w/ more prompt actions by [@zachdaniel](https://github.com/zachdaniel)

* multi-provider support prerequisite - eliminate open api spex reliance (#64) by KasparKipp

* Support various additional prompt formats (#72) by [@TwistingTwists](https://github.com/TwistingTwists)

## [v0.2.2](https://github.com/ash-project/ash_ai/compare/v0.2.1...v0.2.2) (2025-06-11)




### Bug Fixes:

* properly close connection after sending the endpoint by [@zachdaniel](https://github.com/zachdaniel)

### Improvements:

* use relative paths in usage rules MCP by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.1](https://github.com/ash-project/ash_ai/compare/v0.2.0...v0.2.1) (2025-06-11)




### Bug Fixes:

* fix installer waiting for input by [@zachdaniel](https://github.com/zachdaniel)

### Improvements:

* make usage rules display all and show file paths instead of by [@zachdaniel](https://github.com/zachdaniel)

## [v0.2.0](https://github.com/ash-project/ash_ai/compare/v0.1.11...v0.2.0) (2025-06-10)




### Features:

* Json Processor for providers that do not support json_schema or tool calling (#49) by [@TwistingTwists](https://github.com/TwistingTwists)

* improvement: Usage rules mcp integration (#60) by [Barnabas Jovanovics](https://https://github.com/barnabasJ)

### Bug Fixes:

* tasks: fix prompt typo (#62) by ChristianAlexander

* endpoint matching for url 'starting from' api.openai.com (#57) by [@TwistingTwists](https://github.com/TwistingTwists)

* fix oban option passing by [@zachdaniel](https://github.com/zachdaniel)

* require an explicit endpoint set by [@zachdaniel](https://github.com/zachdaniel)

* pass tenant to AshOban.run_trigger by [@zachdaniel](https://github.com/zachdaniel)

### Improvements:

* sync usage rules on project creation by [@zachdaniel](https://github.com/zachdaniel)

* more context in error messages (#56) by [@TwistingTwists](https://github.com/TwistingTwists)

* When using Adapter.CompletionTool (for anthropic) add the cache_control (#51) by Rodolfo Torres

* more realistic handling of example generation (#50) by [@TwistingTwists](https://github.com/TwistingTwists)

## [v0.1.11](https://github.com/ash-project/ash_ai/compare/v0.1.10...v0.1.11) (2025-06-04)




### Improvements:

* adapters for prompt-backed actions

* add completion tool adapter, infer it from anthropic

## [v0.1.10](https://github.com/ash-project/ash_ai/compare/v0.1.9...v0.1.10) (2025-05-30)




### Bug Fixes:

* use after_action instead of after_transaction to afford atomic_updates (#43)

## [v0.1.9](https://github.com/ash-project/ash_ai/compare/v0.1.8...v0.1.9) (2025-05-27)




### Bug Fixes:

* remove unnecessary source type from generated chat code

## [v0.1.8](https://github.com/ash-project/ash_ai/compare/v0.1.7...v0.1.8) (2025-05-27)




### Improvements:

* overhaul ash_ai.gen.chat to store tool calls

* make the dev mcp path configurable (#38)

## [v0.1.7](https://github.com/ash-project/ash_ai/compare/v0.1.6...v0.1.7) (2025-05-21)




### Improvements:

* Add usage rules for Ash AI

## [v0.1.6](https://github.com/ash-project/ash_ai/compare/v0.1.5...v0.1.6) (2025-05-21)

### Improvements:

* Rename package_ruels to usage_rules


## [v0.1.5](https://github.com/ash-project/ash_ai/compare/v0.1.4...v0.1.5) (2025-05-21)




### Bug Fixes:

* properly display generators, add new usage-rules.md dev tool

### Improvements:

* add `ash_ai.gen.package_rules` task to create a rules file

## [v0.1.4](https://github.com/ash-project/ash_ai/compare/v0.1.3...v0.1.4) (2025-05-20)




### Bug Fixes:

* Replace doc with description (#36)

## [v0.1.3](https://github.com/ash-project/ash_ai/compare/v0.1.2...v0.1.3) (2025-05-20)




### Bug Fixes:

* use `description` not `doc`

## [v0.1.2](https://github.com/ash-project/ash_ai/compare/v0.1.1...v0.1.2) (2025-05-20)




### Bug Fixes:

* improve chat ui heex template

* don't reply to the initialized notification (#35)

### Improvements:

* update chat heex template. (#33)

## [v0.1.1](https://github.com/ash-project/ash_ai/compare/v0.1.0...v0.1.1) (2025-05-14)




### Bug Fixes:

* more fixes for gen.chat message order

* properly generate chat message log

### Improvements:

* fix update pre_flight permission request for tools

## [v0.1.0](https://github.com/ash-project/ash_ai/compare/v0.1.0...v0.1.0) (2025-05-14)




### Bug Fixes:

* always configure chat queues

* Set additionalProperties to false in parameter_schema (#16)

* Fix load opt not working (#12)

* don't pass nil input in function/4 (#8)

* Fix schema type of actions of Options (#5)

* use `:asc` to put lowest distance records at the top

* use correct ops in vector before action

* use `message` instead of `reason`

### Improvements:

* add `mix ash_ai.gen.mcp`

* dev tools MCP

* remove vector search action

* Add an MCP server support

* support tool-level descriptions

* better name trigger

* use bulk actions for update/destroy

* first draft of `mix ash_ai.gen.chat` (#19)

* allow read actions to be aggregated in addition to run

* set up CI, various fixes and refactors

* Add aggregates to filter properties (#15)

* Add async opt to Tool

* Add load opt to tool (#9)

* Add tenant to opts of setup_ash_ai/2 (#4)

* add installer

* add tenants to action calls in functions

* add `:manual` strategy

* allow specifying tools by name of tool

* strict modes & other various improvements

* make embedding model parameterizable

* remove unnecessary deps, use langchain

* make embedding models for arbitrary vectorization

* use configured name for tools

* make the DSL more `tool` centric

* add vectorize section
