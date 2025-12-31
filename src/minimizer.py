from typing import List, Set, Dict, Optional, Tuple
from collections import defaultdict
from .cfg import CFGBuilder, CFGNode, CFGEdge

class CFGMinimizer:
    def __init__(self, cfg_builder: CFGBuilder):
        self.original = cfg_builder
        self.nodes = cfg_builder.nodes.copy()
        self.edges = cfg_builder.edges.copy()
        self.minimized_nodes: Dict[int, CFGNode] = {}
        self.minimized_edges: List[CFGEdge] = []

    def minimize(self) -> Tuple[Dict[int, CFGNode], List[CFGEdge]]:
        if not self.nodes:
            return {}, []
        
        partitions = self._initial_partition()
        partitions = self._refine_partitions(partitions)
        self._build_minimized_cfg(partitions)
        return self.minimized_nodes, self.minimized_edges
    
    def _initial_partition(self) -> List[Set[int]]:
        segment_to_nodes: Dict[int, Set[int]] = defaultdict(set)
        for node_id, node in self.nodes.items():
            segment_to_nodes[node.segment.start_pc].add(node_id)
        
        return list(segment_to_nodes.values())
    
    def _get_partition_index(self, node_id: int, partitions: List[Set[int]]) -> int:
        for index, part in enumerate(partitions):
            if node_id in part:
                return index
        return -1
    
    def _get_successor_signature(self, node_id: int, partitions: List[Set[int]]) -> Tuple:
        node = self.nodes.get(node_id)
        if node is None:
            return ()
        sig = []
        edge_by_type: Dict[str, List[int]] = defaultdict(list)

        for edge in self.edges:
            if edge.source == node_id:
                target_partition = self._get_partition_index(edge.target, partitions)
                edge_by_type[edge.edge_type].append(target_partition)
        for edge_type in sorted(edge_by_type.keys()):
            targets = tuple(sorted(edge_by_type[edge_type]))
            sig.append((edge_type, targets))
        
        return tuple(sig)

    def _refine_partitions(self, partitions: List[Set[int]]) -> List[Set[int]]:
        changed = True

        while changed:
            changed = False
            new_partitions = []

            for part in partitions:
                if len(part) <= 1:
                    new_partitions.append(part)
                    continue

                signature_to_nodes: Dict[Tuple, Set[int]] = defaultdict(set)
                for node_id in part:
                    sig = self._get_successor_signature(node_id, partitions)
                    signature_to_nodes[sig].add(node_id)
                
                if len(signature_to_nodes) > 1:
                    changed = True
                    for nodes in signature_to_nodes.values():
                        new_partitions.append(nodes)
                else:
                    new_partitions.append(part)
            partitions = new_partitions
        return partitions

    def _build_minimized_cfg(self, partitions: List[Set[int]]) -> None:
        old_to_new: Dict[int, int] = {}

        for new_id, partition in enumerate(partitions):
            for old_id in partition:
                old_to_new[old_id] = new_id
        
        for new_id, partition in enumerate(partitions):
            representative_id = min(partition)
            original_node = self.nodes[representative_id]

            new_node = CFGNode(
                id = new_id,
                segment = original_node.segment,
                entry_state = original_node.entry_state
            )
            self.minimized_nodes[new_id] = new_node

        seen_edges: Set[Tuple[int, int, int]] = set()
        for edge in self.edges:
            new_source = old_to_new.get(edge.source)
            new_target = old_to_new.get(edge.target)

            if new_source is None or new_target is None:
                continue

            edge_key = (new_source, new_target, edge.edge_type)
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                new_edge = CFGEdge(
                    source = new_source,
                    target = new_target,
                    edge_type = edge.edge_type
                )
                self.minimized_edges.append(new_edge)
            
        for edge in self.minimized_edges:
            source_node = self.minimized_nodes[edge.source]
            target_node = self.minimized_nodes[edge.target]
            if edge.target not in source_node.successors:
                source_node.successors.append(edge.target)
            if edge.source not in target_node.predecessors:
                target_node.predecessors.append(edge.source)
    
    def get_minimized_dot(self) -> str:
        lines = ["digraph MinimizedCFG {"]
        lines.append("  rankdir=TB;")
        lines.append("  node [shape=box, footname=monospace];")
        lines.append("")

        for node_id, node in self.minimized_nodes.items():
            label_lines = [f"Segment {node_id} [0x{node.segment.start_pc:x}]"]
            for instr in node.segment.instructions[:10]:
                if instr.immediate is not None:
                    label_lines.append(f"{instr.mnemonic} 0x{instr.immediate:x}")
                else:
                    label_lines.append(instr.mnemonic)
            if len(node.segment.instructions) > 10:
                label_lines.append("...")
        
            label = "\\n".join(label_lines)
            lines.append(f'  node{node_id} [label="{label}"];')
        
        lines.append("")

        for edge in self.minimized_edges:
            style = ""
            if edge.edge_type == "jumpi_fall":
                style = ' [style=dashed, label="false"]'
            elif edge.edge_type == "jumpi_taken":
                style = ' [label="true"]'
            elif "unknown" in edge.edge_type:
                style = ' [style=dotted, color=red]'
        
            lines.append(f'  node{edge.source} -> node{edge.target}{style};')
        
        lines.append("}")
        return "\n".join(lines)

    def print_minimized_cfg(self) -> None:
        print("Minimized Control Flow Graph:")
        print("=" * 50)
        print(f"Original nodes: {len(self.nodes)}")
        print(f"Minimized nodes: {len(self.minimized_nodes)}")
        print(f"Original edges: {len(self.edges)}")
        print(f"Minimized edges: {len(self.minimized_edges)}")
        print("")

        for node_id in sorted(self.minimized_nodes.keys()):
            node = self.minimized_nodes[node_id]
            print(f"\nNode {node_id}: Segment @ 0x{node.segment.start_pc:x}")
            print("-" * 30)

            for instr in node.segment.instructions:
                print(f"  {instr}")
            
            print(f"\n Exit type: {node.segment.exit_type}")
            print(f" Successors: {node.successors}")
            print(f" Predecessors: {node.predecessors}")

def minimize_cfg(cfg_builder: CFGBuilder) -> CFGMinimizer:
    minimizer = CFGMinimizer(cfg_builder)
    minimizer.minimize()
    return minimizer