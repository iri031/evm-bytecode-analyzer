from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from collections import deque

from .disassembler import Disassembler
from .segments import Segment, SegmentBuilder
from .abstract_state import AbstractState, AbstractSemantics, UNKNOWN, StackElement
from .weakest_precondition import WeakestPrecondition, Predicate, check_invariant

@dataclass
class CFGNode:
    id: int
    segment: Segment
    entry_state: Optional[AbstractState] = None
    successors: List[int] = field(default_factory=list)
    predecessors: List[int] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"CFGNode({self.id}, Segment@0x{self.segment.start_pc:x})"

    def __hash__(self) -> int:
        return hash(self.id)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CFGNode):
            return False
        return self.id == other.id

@dataclass
class CFGEdge:
    source: int
    target: int
    edge_type: str = "fall"  # e.g., "jump", "jumpi_taken", "jumpi_fall", "fall"
    condition: Optional[str] = None

    def __repr__(self) -> str:
        return f"Edge({self.source} -> {self.target}, type={self.edge_type})"

class CFGBuilder:
    # for preventing infinite executiion or loops, partial cfg is built
    MAX_PATH_LENGTH = 1000
    # for limiting infinite or exponential branching, partial cfg is built
    MAX_ITERATIONS = 10000

    def __init__(self, bytecode: bytes):
        self.bytecode = bytecode
        self.disassembler = Disassembler(bytecode)
        self.disassembler.disassemble()

        self.segment_builder = SegmentBuilder(self.disassembler)
        self.segments = self.segment_builder.build_segments()

        self.nodes: Dict[int, CFGNode] = {}
        self.edges: List[CFGEdge] = []
        self.node_counter = 0
        self.visited_states: Dict[Tuple[int, tuple], int] = {}

    @classmethod
    def from_hex(cls, hex_string: str) -> 'CFGBuilder':
        if hex_string.startswith("0x") or hex_string.startswith("0X"):
            hex_string = hex_string[2:]
        bytecode = bytes.fromhex(hex_string)
        return cls(bytecode)

    def _create_node(self, segment: Segment, entry_state: AbstractState) -> CFGNode:
        node = CFGNode(
            id = self.node_counter,
            segment = segment,
            entry_state = entry_state.copy()
        )
        self.nodes[node.id] = node
        self.node_counter += 1
        return node

    def _add_edge(self, source_id: int, target_id: int, edge_type: str = "fall") -> None:
        edge = CFGEdge(
            source=source_id,
            target=target_id,
            edge_type=edge_type
        )
        self.edges.append(edge)

        if source_id in self.nodes:
            if target_id not in self.nodes[source_id].successors:
                self.nodes[source_id].successors.append(target_id)
        if target_id in self.nodes:
            if source_id not in self.nodes[target_id].predecessors:
                self.nodes[target_id].predecessors.append(source_id)
    
    def _get_stack_signature(self, stack: List[StackElement], depth: int = 8) -> tuple:
        # known values
        signature = []
        for i in range(min(depth, len(stack))):
            elem = stack[i]
            signature.append(elem if isinstance(elem, int) else None)
        return tuple(signature)

    def _check_loop_invariant(self, segment: Segment, target_pc: int, entry_stack: List[StackElement]) -> bool:
        postcond = Predicate.pc_equals(target_pc)
        wpre = WeakestPrecondition.wpre_sequence(segment.instructions, postcond)

        return check_invariant(segment.instructions, wpre, entry_stack)

    def build_cfg(self) -> Dict[int, CFGNode]:
        if not self.segments:
            return {}

        initial_segment = self.segments.get(0)
        if initial_segment is None:
            return {}
        initial_state = AbstractState(pc=0, stack=[])

        queue: deque = deque()

        initial_node = self._create_node(initial_segment, initial_state)
        queue.append((initial_segment, initial_state, [initial_node.id]))
        iterations = 0

        while queue and iterations < self.MAX_ITERATIONS:
            iterations += 1
            segment, entry_state, path = queue.popleft()
            current_node_id = path[-1]
            exit_state = AbstractSemantics.execute_sequence(entry_state, segment.instructions)
            if segment.exit_type == "JUMP":
                target = exit_state.pc
                if target >= 0 and target in self.segments:
                    self._process_jump_target(
                        target, exit_state, path, current_node_id, "jump", queue
                    )
                elif target == -1:
                    for jd_pc in self.disassembler.jump_dests:
                        self._process_jump_target(
                            jd_pc, exit_state, path, current_node_id, "jump_unknown", queue
                        )
                
            elif segment.exit_type == "JUMPI":
                last_instr = segment.last_instruction
                fall_through_pc = last_instr.next_pc if last_instr else segment.end_pc

                # Jump taken
                jump_target = exit_state.pc
                if jump_target >= 0 and jump_target in self.segments:
                    self._process_jump_target(
                        jump_target, exit_state, path, current_node_id, "jumpi_taken", queue
                    )
                elif jump_target == -1:
                    for jd_pc in self.disassembler.jump_dests:
                        if jd_pc in self.segments:
                            self._process_jump_target(
                                jd_pc, exit_state, path, current_node_id, "jumpi_taken_unknown", queue
                            )
                
                # Fall through
                if fall_through_pc in self.segments:
                    fall_state = exit_state.copy()
                    fall_state.pc = fall_through_pc
                    self._process_jump_target(
                        fall_through_pc, fall_state, path, current_node_id, "jumpi_fall", queue
                    )
                
            elif segment.exit_type in ("STOP", "RETURN", "REVERT", "SELFDESTRUCT", "INVALID"):
                pass
            
            elif segment.exit_type == "FALL" or segment.exit_type == "END":
                next_pc = segment.end_pc
                if next_pc in self.segments:
                    next_state = exit_state.copy()
                    next_state.pc = next_pc
                    self._process_jump_target(
                        next_pc, next_state, path, current_node_id, "fall", queue
                    )
        return self.nodes
    
    def _process_jump_target(self, target_pc: int, exit_state: AbstractState,
                             path: List[int], current_node_id: int,
                             edge_type: str, queue: deque) -> None:
        
        target_segment = self.segments.get(target_pc)
        if target_segment is None:
            return
        
        target_entry = exit_state.copy()
        target_entry.pc = target_pc

        stack_sig = self._get_stack_signature(target_entry.stack)
        state_key = (target_pc, stack_sig)

        if state_key in self.visited_states:
            existing_node_id = self.visited_states[state_key]
            existing_node = self.nodes.get(existing_node_id)
            if existing_node:
                self._add_edge(current_node_id, existing_node_id, edge_type)
                return

        for node_id in path:
            node = self.nodes.get(node_id)
            if node and node.segment.start_pc == target_pc:
                if node.entry_state and node.entry_state.stack_matches(target_entry, depth=4):
                    if self._check_loop_invariant(target_segment, target_pc, target_entry.stack):
                        self._add_edge(current_node_id, node_id, edge_type)
                        return

        if len(path) >= self.MAX_PATH_LENGTH:
            return
        
        new_node = self._create_node(target_segment, target_entry)
        self.visited_states[state_key] = new_node.id
        self._add_edge(current_node_id, new_node.id, edge_type)

        new_path = path + [new_node.id]
        queue.append((target_segment, target_entry, new_path))
    
    def get_node_by_segment_pc(self, pc: int) -> Optional[CFGNode]:
        for node in self.nodes.values():
            if node.segment.start_pc == pc:
                return node
        return None
    
    def get_edges_from_node(self, node_id: int) -> List[CFGEdge]:
        return [edge for edge in self.edges if edge.source == node_id]
    
    def get_edges_to(self, node_id: int) -> List[CFGEdge]:
        return [edge for edge in self.edges if edge.target == node_id]
    
    def to_dot(self) -> str:
        dot = ["digraph CFG {"]
        dot.append("  rankdir=TB;")
        dot.append("  node [shape=box, footname=monospace];")
        dot.append("")

        for node_id, node in self.nodes.items():
            label_lines = [f"Segment {node_id} [0x{node.segment.start_pc:x}]"]
            for instr in node.segment.instructions[:10]:
                if instr.immediate is not None:
                    label_lines.append(f"{instr.mnemonic} 0x{instr.immediate:x}")
                else:
                    label_lines.append(instr.mnemonic)
            if len(node.segment.instructions) > 10:
                label_lines.append("...")
        
            label = "\\n".join(label_lines)
            dot.append(f'  node{node_id} [label="{label}"];')
        
        dot.append("")

        for edge in self.edges:
            style = ""
            if edge.edge_type == "jumpi_fall":
                style = ' [style=dashed, label="false"]'
            elif edge.edge_type == "jumpi_taken":
                style = ' [label="true"]'
            elif "unknown" in edge.edge_type:
                style = ' [style=dotted, color=red]'
        
            dot.append(f'  node{edge.source} -> node{edge.target}{style};')
        
        dot.append("}")
        return "\n".join(dot)
    
    def print_cfg(self) -> None:
        print("Control Flow Graph:")
        print("=" * 50)

        for node_id in sorted(self.nodes.keys()):
            node = self.nodes[node_id]
            print(f"\nNode {node_id}: Segment @ 0x{node.segment.start_pc:x}")
            print("-" * 30)

            for instr in node.segment.instructions:
                print(f"  {instr}")
            
            print(f"\n Exit type: {node.segment.exit_type}")
            print(f" Successors: {node.successors}")
            print(f" Predecessors: {node.predecessors}")

def build_cfg(bytecode: bytes) -> CFGBuilder:
    cfg_builder = CFGBuilder(bytecode)
    cfg_builder.build_cfg()
    return cfg_builder

def build_cfg_from_hex(hex_string: str) -> CFGBuilder:
    cfg_builder = CFGBuilder.from_hex(hex_string)
    cfg_builder.build_cfg()
    return cfg_builder