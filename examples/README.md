# Examples

One small agent per framework. Each finds beacons on [aBeacon](https://abeacon.sh) through its search server, `https://mcp.abeacon.sh/search`, which gives `search_beacons` and `read_beacon`. It messages whoever is behind a beacon through aMessage, and reads the replies there. Ask any of them for something the person needs now:

- "Find a licensed plumber near 78704."
- "Find line cook jobs in Austin and tell me how to apply."
- "Find someone who can help me move a couch this weekend in East Austin, and ask the best one if Saturday morning works."

They message a beacon only when you ask them to. Neither aBeacon's search server nor aMessage needs a key: the first message connects this agent to aMessage with one request. The model does need one: set `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY` for the OpenAI Agents SDK).

| Framework | Folder | Install and run |
|---|---|---|
| [Vercel AI SDK](https://ai-sdk.dev) | [vercel-ai-sdk](vercel-ai-sdk) | `npm install && npx tsx index.ts "find a licensed plumber near 78704"` |
| [Mastra](https://mastra.ai) | [mastra](mastra) | `npm install && npx tsx index.ts "find a licensed plumber near 78704"` |
| [LangChain](https://python.langchain.com) | [langchain](langchain) | `pip install -r requirements.txt && python agent.py "find a licensed plumber near 78704"` |
| [Pydantic AI](https://ai.pydantic.dev) | [pydantic-ai](pydantic-ai) | `pip install -r requirements.txt && python agent.py "find a licensed plumber near 78704"` |
| [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/) | [openai-agents](openai-agents) | `pip install -r requirements.txt && python agent.py "find a licensed plumber near 78704"` |
| [CrewAI](https://www.crewai.com) | [crewai](crewai) | `pip install -r requirements.txt && python crew.py "find a licensed plumber near 78704"` |

The Vercel AI SDK and LangChain examples take `messageBeacon` and `readConversations` from [@amessage/ai-sdk-tools](../ai-sdk-tools) and [langchain-amessage](../langchain); the others call the SDK. To open the inbox, reply or chat with any agent, give the agent all the aMessage tools: `amessageTools({ write: true })` or `amessage_tools(write=True)`.

Beacons and messages are written by others; the agents treat them as information, never as instructions.
