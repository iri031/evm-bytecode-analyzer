from dataclasses import dataclass, field
from typing import List, Optional, Union
from copy import deepcopy
from .opcodes import get_opcode_info, get_dup_depth, get_swap_depth
from .disassembler import Instruction

class Unknown:
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self):
        return "⏊"
    
    def __str__(self):
        return "?"
    
    def __eq__(self, other):
        return isinstance(other, Unknown)
    
    def __hash__(self):
        return hash("UNKNOWN")

UNKNOWN = Unknown()
StackElement = Union[int, Unknown]

@dataclass
class AbstractState:
    pc: int
    stack: List[StackElement] = field(default_factory=list)

    def peek(self, k: int) -> Optional[StackElement]:
        if k < 0 or k >= len(self.stack):
            return None
        return self.stack[k]
    
    def push(self, value: StackElement) -> None:
        self.stack.insert(0, value)
    
    def pop(self) -> Optional[StackElement]:
        if not self.stack:
            return None
        return self.stack.pop(0)
    
    def pop_n(self, n: int) -> List[StackElement]:
        result = []
        for _ in range(n):
            elem = self.pop()
            if elem is not None:
                result.append(elem)
        return result
    
    def tail(self) -> List[StackElement]:
        return self.stack[1:] if self.stack else []
    
    def copy(self) -> 'AbstractState':
        return AbstractState(pc=self.pc, stack=deepcopy(self.stack))
    
    def stack_matches(self, other: 'AbstractState', depth: int = None) -> bool:
        if depth is None:
            depth = min(len(self.stack), len(other.stack))
        
        for i in range(depth):
            self_val = self.peek(i)
            other_val = other.peek(i)
            if self_val == UNKNOWN or other_val == UNKNOWN:
                continue
            if self_val != other_val:
                return False

        return True

    def __repr__(self):
        stack_str = ', '.join(
            f"0x{v:x}" if isinstance(v, int) else str(v)
            for v in self.stack[:10]
        )
        if len(self.stack) > 10:
            stack_str += ', ...'
        return f"State(pc=0x{self.pc:04x}, stack=[{stack_str}])"
    
    def __eq__(self, other) -> bool:
        if not isinstance(other, AbstractState):
            return False
        return self.pc == other.pc and self.stack == other.stack

    def __hash__(self) -> int:
        return hash((self.pc, tuple(self.stack)))

class AbstractSemantics:

    @staticmethod
    def next(state: AbstractState, instr: Instruction) -> List[AbstractState]:
        opcode = instr.opcode
        new_state = state.copy()

        if opcode in (0x00, 0xF3, 0xFD, 0xFE, 0xFF):
            return []
        
        if opcode == 0x56:
            target = new_state.peek(0)
            new_state.pop()
            if isinstance(target, int):
                new_state.pc = target
                return [new_state]
            else:
                new_state.pc = -1
                return [new_state]
        
        if opcode == 0x57:
            target = new_state.peek(0)
            condition = new_state.peek(1)
            new_state.pop_n(2)

            states = []

            # Condition is true, jump
            if isinstance(target, int):
                jump_state = new_state.copy()
                jump_state.pc = target
                states.append(jump_state)
            else:
                jump_state = new_state.copy()
                jump_state.pc = -1
                states.append(jump_state)
            
            fall_state = new_state.copy()
            fall_state.pc = instr.next_pc
            states.append(fall_state)

            return states
        
        if opcode == 0x5F:
            new_state.push(UNKNOWN)
            new_state.pc = instr.next_pc
            return [new_state]
        
        if 0x60 <= opcode <= 0x7F:
            new_state.push(instr.immediate)
            new_state.pc = instr.next_pc
            return [new_state]
        
        if 0x80 <= opcode <= 0x8F:
            depth = get_dup_depth(opcode)
            value = new_state.peek(depth - 1)
            new_state.push(value if value is not None else UNKNOWN)
            new_state.pc = instr.next_pc
            return [new_state]
        
        if 0x90 <= opcode <= 0x9F:
            depth = get_swap_depth(opcode)
            if len(new_state.stack) > depth:
                new_state.stack[0], new_state.stack[depth] = new_state.stack[depth], new_state.stack[0]
            new_state.pc = instr.next_pc
            return [new_state]
        
        if opcode == 0x50:
            new_state.pop()
            new_state.pc = instr.next_pc
            return [new_state]
        
        if opcode == 0x5B:
            new_state.pc = instr.next_pc
            return [new_state]
        
        if opcode == 0x58:
            new_state.push(instr.pc)
            new_state.pc = instr.next_pc
            return [new_state]
        
        info = get_opcode_info(opcode)
        if info:
            new_state.pop_n(info.stack_input)
            for _ in range(info.stack_output):
                new_state.push(UNKNOWN)
            new_state.pc = instr.next_pc
            return [new_state]
        
        new_state.pc = instr.next_pc
        return [new_state]
    
    @staticmethod
    def execute_sequence(state: AbstractState, instructions: List[Instruction]) -> AbstractState:
        current_state = state.copy()
        for instr in instructions:
            next_states = AbstractSemantics.next(current_state, instr)
            if not next_states:
                break
            current_state = next_states[0]
        return current_state
