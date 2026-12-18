from typing import Literal

from langgraph.graph import END, START, StateGraph

from app.graph.nodes import Nodes
from app.graph.state import DiagnosisState


def after_topology(state: DiagnosisState) -> Literal["gateway_collect_node", "report_node"]:
    return "gateway_collect_node" if state["topology"] is not None else "report_node"


def after_gateway(state: DiagnosisState) -> Literal["report_node", "backend_collect_node"]:
    return "report_node" if state["attack_confirmed"] else "backend_collect_node"


def build_workflow(nodes: Nodes):
    graph = StateGraph(DiagnosisState)
    graph.add_node("resolve_topology_node", nodes.resolve_topology_node)
    graph.add_node("gateway_collect_node", nodes.gateway_collect_node)
    graph.add_node("gateway_judge_node", nodes.gateway_judge_node)
    graph.add_node("backend_collect_node", nodes.backend_collect_node)
    graph.add_node("fault_point_node", nodes.fault_point_node)
    graph.add_node("report_node", nodes.report_node)
    graph.add_edge(START, "resolve_topology_node")
    graph.add_conditional_edges("resolve_topology_node", after_topology)
    graph.add_edge("gateway_collect_node", "gateway_judge_node")
    graph.add_conditional_edges("gateway_judge_node", after_gateway)
    graph.add_edge("backend_collect_node", "fault_point_node")
    graph.add_edge("fault_point_node", "report_node")
    graph.add_edge("report_node", END)
    return graph.compile()
