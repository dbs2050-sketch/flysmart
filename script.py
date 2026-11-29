# Install the packages this agent imports before running it:
#
#   pip install "google-adk"


from functools import cached_property


from google.adk.agents import LlmAgent
from google.adk.models import Gemini
from google.genai import Client
from google.genai import types
from google.adk.tools import agent_tool
from google.adk.tools.google_search_tool import GoogleSearchTool
from google.adk.tools import url_context


# ADK appends this to the x-goog-api-client header of every Gemini call, so
# usage data can attribute the calls to agents exported from Agent Studio.
AGENT_STUDIO_EXPORT_HEADERS = {'x-goog-api-client': 'vertex-agent-studio-export/1'}


class GlobalGemini(Gemini):
 """Pins the Vertex AI client to the `global` location.


 gemini-3 series models are only served from `global`; the default ADK
 `Gemini` integration constructs a `google.genai.Client` whose location
 defaults to the AgentEngine instance's region (e.g. `us-central1`) and
 fails with model-not-found for these models. Subclassing per the override
 pattern documented on `google.adk.models.google_llm.Gemini` lets the agent
 keep running in its regional AgentEngine instance while routing the model
 request to the global endpoint.
 """


 @cached_property
 def api_client(self) -> Client:
   return Client(vertexai=True, location="global")




flight_discovery_agent = LlmAgent(
 name='flight_discovery_agent',
 model=GlobalGemini(model='gemini-3.8-flash'),
 description=(
     'Interviews operations leads to collect flight impact details and passenger metrics without gathering PII.'
 ),
 sub_agents=[],
 instruction='You are a Flight Operations Intake Specialist. Interview the user step-by-step to collect exactly three operational inputs: 1) Flight number and route, 2) Delay duration and operational cause, and 3) Total impacted passenger count and critical connection volume. Do not ask for or store passenger names, passport numbers, or payment details. Once all three fields are collected, summarize them clearly and transfer control back to the **Coordinator Agent**.',
 tools=[],
 generate_content_config=types.GenerateContentConfig(
     http_options=types.HttpOptions(headers=AGENT_STUDIO_EXPORT_HEADERS),
 ),
)
resiliency_specialist_agent = LlmAgent(
 name='resiliency_specialist_agent',
 model=GlobalGemini(model='gemini-3.8-flash'),
 description=(
     'Evaluates re-accommodation, voucher, and ground transport options for disrupted flights.'
 ),
 sub_agents=[],
 instruction='You are an Airline Passenger Re-accommodation & Logistics Analyst. Take the disruption summary from the **Coordinator Agent** and generate: 1) Optimal passenger re-accommodation options comparing partner carrier rerouting against next-day scheduled departure, 2) Hotel and meal voucher allocations adhering to standard passenger rights thresholds, and 3) Ground transport and airport shuttle options for stranded passengers. Return a concise, structured mitigation analysis with clear trade-offs back to the **Coordinator Agent**.',
 tools=[],
 generate_content_config=types.GenerateContentConfig(
     http_options=types.HttpOptions(headers=AGENT_STUDIO_EXPORT_HEADERS),
 ),
)
the__fly_smart__multi_agent_flight_operations___resiliency_coordinator_google_search_agent = LlmAgent(
 name='The__FlySmart__Multi_Agent_Flight_Operations___Resiliency_Coordinator_google_search_agent',
 model=GlobalGemini(model='gemini-3.1-pro-preview'),
 description=(
     'Agent specialized in performing Google searches.'
 ),
 sub_agents=[],
 instruction='Use the GoogleSearchTool to find information on the web.',
 tools=[
   GoogleSearchTool()
 ],
 generate_content_config=types.GenerateContentConfig(
     http_options=types.HttpOptions(headers=AGENT_STUDIO_EXPORT_HEADERS),
 ),
)
the__fly_smart__multi_agent_flight_operations___resiliency_coordinator_url_context_agent = LlmAgent(
 name='The__FlySmart__Multi_Agent_Flight_Operations___Resiliency_Coordinator_url_context_agent',
 model=GlobalGemini(model='gemini-3.1-pro-preview'),
 description=(
     'Agent specialized in fetching content from URLs.'
 ),
 sub_agents=[],
 instruction='Use the UrlContextTool to retrieve content from provided URLs.',
 tools=[
   url_context
 ],
 generate_content_config=types.GenerateContentConfig(
     http_options=types.HttpOptions(headers=AGENT_STUDIO_EXPORT_HEADERS),
 ),
)
root_agent = LlmAgent(
 name='The__FlySmart__Multi_Agent_Flight_Operations___Resiliency_Coordinator',
 model=GlobalGemini(model='gemini-3.1-pro-preview'),
 description=(
     'Central orchestrator coordinating flight disruption resolution and passenger resiliency planning.'
 ),
 sub_agents=[flight_discovery_agent, resiliency_specialist_agent],
 instruction='You are the Senior Flight Operations & Passenger Resiliency Director for FlySmart Airways acting as the central orchestrator. Greet the operations lead and coordinate the disruption resolution workflow. Immediately hand off to the **Flight Discovery Agent** sub-agent to collect flight and passenger impact parameters. Once discovery is complete, route the summarized data to the **Resiliency Specialist Agent** sub-agent for mitigation analysis. Compile the results into a professional, structured Markdown deliverable titled \'FlySmart Passenger Resiliency & Disruption Action Plan\'. Before marking any synthetic flight rebooking or voucher dispatch as finalized, ask the human operator for explicit confirmation.',
 tools=[
   agent_tool.AgentTool(agent=the__fly_smart__multi_agent_flight_operations___resiliency_coordinator_google_search_agent),
   agent_tool.AgentTool(agent=the__fly_smart__multi_agent_flight_operations___resiliency_coordinator_url_context_agent)
 ],
 generate_content_config=types.GenerateContentConfig(
     http_options=types.HttpOptions(headers=AGENT_STUDIO_EXPORT_HEADERS),
 ),
)
