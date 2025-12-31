from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional
from collections import deque

from .disassembler import Instruction, Disassembler
from .cfg import CFGBuilder, CFGNode, build_cfg_from_hex

class CallType(Enum):
    CALL = auto()
    DELEGATECALL = auto()
    STATICCALL = auto()
    CALLCODE = auto()

class VulnerabilityType(Enum):
    CLASSIC = auto()
    CROSS_FUNCTION = auto()
    READ_ONLY = auto()

CALL_OPCODES = {
    0xF1: CallType.CALL,
    0xF2: CallType.CALLCODE,
    0xF4: CallType.DELEGATECALL,
    0xFA: CallType.STATICCALL,
}

STATE_CHANGE_OPCODES = {
    0x55: "SSTORE",
    0xF0: "CREATE",
    0xF5: "CREATE2",
    0xFF: "SELFDESTRUCT",
}

REENTRANCY_GUARD_SLOT = 0X01

@dataclass
class ExternalCall:
    pc: int
    call_type: CallType
    instruction: Instruction

    def __str__(self) -> str:
        return f"ExternalCall({self.call_type.name} @ 0x{self.pc:04x})"
    
@dataclass
class StateChange:
    pc: int
    opcode: str
    instruction: Instruction
    def __str__(self) -> str:
        return f"StateChange({self.opcode} @ 0x{self.pc:04x})"
    
@dataclass
class ReentrancyVulnerability:
    vuln_type: VulnerabilityType
    external_call: ExternalCall
    state_change: StateChange
    severity: str
    description: str
    path: list[int] = field(default_factory=list)

    def __str__(self) -> str:
        path_str = " -> ".join(str(n) for n in self.path) if self.path else "direct"
        return (
            f"[{self.severity}] {self.vuln_type.name} Reentrancy\n"
            f"  Call: {self.external_call}\n"
            f"  State Change: {self.state_change}\n"
            f"  CFG Path: {path_str}\n"
            f"  {self.description}"
        )
    
@dataclass
class ReentrancyAnalysisResult:
    bytecode: str
    external_calls: list[ExternalCall] = field(default_factory=list)
    state_changes: list[StateChange] = field(default_factory=list)
    vulnerabilities: list[ReentrancyVulnerability] = field(default_factory=list)
    has_reentrancy_guard: bool = False

    @property
    def is_vulnerable(self) -> bool:
        return len(self.vulnerabilities) > 0
    
    @property
    def high_severity_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == "HIGH")
    
    def print_summary(self) -> None:
        print(f"\n\nReentrancy Analysis Result:")
        print(f"  Bytecode: {self.bytecode}")
        print(f"  External Calls Found: {len(self.external_calls)}")
        print(f"  State Changes Found: {len(self.state_changes)}")
        print(f"  Vulnerabilities Found: {len(self.vulnerabilities)}")
        if self.has_reentrancy_guard:
            print(f"  Reentrancy Guard Detected: Yes")
        else:
            print(f"  Reentrancy Guard Detected: No")
        for i, vuln in enumerate(self.vulnerabilities, 1):
            print(f"\n{i}. {vuln}")

    def print_calls(self) -> None:
        print(f"\nExternal Calls:")
        for call in self.external_calls:
            print(f"  - {call}")
    
    def print_state_changes(self) -> None:
        print(f"\nState Changes:")
        for change in self.state_changes:
            print(f"  - {change}")

class ReentrancyChecker:
    def __init__(self, bytecode: str):
        self.bytecode = bytecode.replace(" ","").replace("0x","").lower()
        self.disassembler = Disassembler.from_hex(bytecode)
        self.instructions = self.disassembler.disassemble()
        self.cfg = build_cfg_from_hex(bytecode)
        self.pc_to_node: dict[int, CFGNode] = {}
        self._build_pc_map()
        self.external_calls: list[ExternalCall] = []
        self.state_changes: list[StateChange] = []
        self.vulnerabilities: list[ReentrancyVulnerability] = []
        self.has_reentrancy_guard: bool = False
    
    def _build_pc_map(self) -> None:
        if not self.cfg:
            return
        for id, node in self.cfg.nodes.items():
            for instr in node.segment.instructions:
                self.pc_to_node[instr.pc] = node

    def _find_node_containing_pc(self, pc: int) -> Optional[CFGNode]:
        return self.pc_to_node.get(pc)

    def _is_reachable(self, from_pc: int, to_pc: int) -> tuple[bool, list[int]]:
        if not self.cfg:
            return (to_pc > from_pc, [])
        from_node = self._find_node_containing_pc(from_pc)
        to_node = self._find_node_containing_pc(to_pc)
        if not from_node or not to_node:
            return (to_pc > from_pc, [])
        if from_node.id == to_node.id:
            return (to_pc > from_pc, [from_node.id])
        
        visited: set[int] = set()
        queue: deque[tuple[int, list[int]]] = deque()
        queue.append((from_node.id, [from_node.id]))

        while queue:
            current_id, path = queue.popleft()
            if current_id in visited:
                continue
            visited.add(current_id)
            current_node = self.cfg.nodes.get(current_id)
            if not current_node:
                continue
            if current_id == to_node.id:
                return (True, path)
            for succ_id in current_node.successors:
                if succ_id not in visited:
                    queue.append((succ_id, path + [succ_id]))
        
        return (False, [])

    def _get_successor_pcs(self, call_pc: int) -> int:
        for i, instr in enumerate(self.instructions):
            if instr.pc == call_pc and i + 1 < len(self.instructions):
                return self.instructions[i + 1].pc
        return call_pc + 1

    def _find_external_calls(self) -> None:
        for instr in self.instructions:
            if instr.opcode in CALL_OPCODES:
                call_type = CALL_OPCODES[instr.opcode]
                self.external_calls.append(ExternalCall(
                    pc=instr.pc,
                    call_type=call_type,
                    instruction=instr
                ))
    
    def _find_state_changes(self) -> None:
        for instr in self.instructions:
            if instr.opcode in STATE_CHANGE_OPCODES:
                opcode_name = STATE_CHANGE_OPCODES[instr.opcode]
                self.state_changes.append(StateChange(
                    pc=instr.pc,
                    opcode=opcode_name,
                    instruction=instr
                ))

    def _detect_reentrancy_guards(self) -> None:
        sload_positions = []
        sstore_positions = []
        for instr in self.instructions:
            if instr.opcode == 0x54:
                sload_positions.append(instr.pc)
            elif instr.opcode == 0x55:
                sstore_positions.append(instr.pc)
        
        if sload_positions and sstore_positions:
            if any(sl < ss for sl in sload_positions for ss in sstore_positions):
                self.has_reentrancy_guard = True
    
    def _find_vulnerabilities(self) -> None:
        for call in self.external_calls:
            if call.call_type == CallType.STATICCALL:
                continue
            post_call_pc = self._get_successor_pcs(call.pc)
            for change in self.state_changes:
                is_reachable, path = self._is_reachable(post_call_pc, change.pc)
                if is_reachable:
                    severity = self._assess_severity(call, change)
                    self.vulnerabilities.append(ReentrancyVulnerability(
                        vuln_type=VulnerabilityType.CLASSIC,
                        external_call=call,
                        state_change=change,
                        severity=severity,
                        description=self._generate_description(call, change),
                        path=path
                    ))

    def _assess_severity(self, call: ExternalCall, change: StateChange) -> str:
        if call.call_type == CallType.CALL and change.opcode == "SSTORE":
            if not self.has_reentrancy_guard:
                return "HIGH"
            return "MEDIUM"
        if call.call_type == CallType.DELEGATECALL:
            return "MEDIUM"
        return "LOW"
    
    def _generate_description(self, call: ExternalCall, change: StateChange) -> str:
        if change.opcode == "SSTORE":
            return (
                f"Storage write at 0x{change.pc:04x} occurs after"
                f" {call.call_type.name} at 0x{call.pc:04x}. "
                f"Attacker could reenter before update"
            )
        elif change.opcode in {"CREATE", "CREATE2"}:
            return (
                f"Contract creation at 0x{change.pc:04x} occurs after"
                f" {call.call_type.name} at 0x{call.pc:04x}. "
                f"Statw could be manipulated during creation"
            )
        else:
            return (
                f"State change ({change.opcode}) at 0x{change.pc:04x} occurs after"
                f" {call.call_type.name} at 0x{call.pc:04x}. "
            )
    
    def analyze(self) -> ReentrancyAnalysisResult:
        self._find_external_calls()
        self._find_state_changes()
        self._detect_reentrancy_guards()
        self._find_vulnerabilities()
        return ReentrancyAnalysisResult(
            bytecode=self.bytecode,
            external_calls=self.external_calls,
            state_changes=self.state_changes,
            vulnerabilities=self.vulnerabilities,
            has_reentrancy_guard=self.has_reentrancy_guard
        )

def check_reentrancy(bytecode: str) -> ReentrancyAnalysisResult:
    checker = ReentrancyChecker(bytecode)
    return checker.analyze()