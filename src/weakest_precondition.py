from dataclasses import dataclass, field
from typing import List, Optional
from enum import Enum, auto
from .abstract_state import StackElement, UNKNOWN, AbstractSemantics, AbstractState
from .opcodes import get_opcode_info, get_dup_depth, get_swap_depth
from .disassembler import Instruction

class PredicateType(Enum):
    PC_EQUALS = auto()
    PEEK_EQUALS = auto()
    TRUE = auto()
    FALSE = auto()
    AND = auto()

@dataclass
class Predicate:
    """
    - PC_EQUALS: pc == value
    - PEEK_EQUALS: Peek(k) == value
    - TRUE: always true
    - FALSE: always false
    - AND: conjunction of multiple predicates
    """
    pred_type: PredicateType
    value: Optional[int] = None
    stack_index: Optional[int] = None
    stack_value: Optional[int] = None
    children: List['Predicate'] = field(default_factory=list)

    @staticmethod
    def pc_equals(value: int) -> 'Predicate':
        return Predicate(pred_type=PredicateType.PC_EQUALS, value=value)

    @staticmethod
    def peek_equals(k: int, value: int) -> 'Predicate':
        return Predicate(pred_type=PredicateType.PEEK_EQUALS, stack_index=k, stack_value=value)

    @staticmethod
    def true_pred() -> 'Predicate':
        return Predicate(pred_type=PredicateType.TRUE)

    @staticmethod
    def false_pred() -> 'Predicate':
        return Predicate(pred_type=PredicateType.FALSE)

    @staticmethod
    def and_pred(preds: List['Predicate']) -> 'Predicate':
        simplified = []
        for p in preds:
            if p.pred_type == PredicateType.FALSE:
                return Predicate.false_pred()
            elif p.pred_type != PredicateType.TRUE:
                simplified.append(p)

        if not simplified:
            return Predicate.true_pred()
        if len(simplified) == 1:
            return simplified[0]
        
        return Predicate(pred_type=PredicateType.AND, children=simplified)

    def copy(self) -> 'Predicate':
        return Predicate(
            pred_type=self.pred_type,
            value=self.value,
            stack_index=self.stack_index,
            stack_value=self.stack_value,
            children=[child.copy() for child in self.children]
        )

    def __repr__(self) -> str:
        if self.pred_type == PredicateType.PC_EQUALS:
            return f"(PC == 0x{self.value:x})"
        elif self.pred_type == PredicateType.PEEK_EQUALS:
            return f"(Peek({self.stack_index}) == 0x{self.stack_value:x})"
        elif self.pred_type == PredicateType.TRUE:
            return "TRUE"
        elif self.pred_type == PredicateType.FALSE:
            return "FALSE"
        elif self.pred_type == PredicateType.AND:
            return " ^ ".join([repr(child) for child in self.children])
        return "UNKNOWN"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Predicate):
            return False
        if self.pred_type != other.pred_type:
            return False
        if self.pred_type == PredicateType.PC_EQUALS:
            return self.value == other.value
        elif self.pred_type == PredicateType.PEEK_EQUALS:
            return self.stack_index == other.stack_index and self.stack_value == other.stack_value
        elif self.pred_type in (PredicateType.TRUE, PredicateType.FALSE):
            return True
        elif self.pred_type == PredicateType.AND:
            return set(repr(c) for c in self.children) == set(repr(c) for c in other.children)
        return True

    def __hash__(self) -> int:
        return hash(repr(self))

class WeakestPrecondition:
    @staticmethod
    def wpre_instruction(instr: Instruction, postcond: Predicate) -> Predicate:
        opcode = instr.opcode
        if postcond.pred_type == PredicateType.PC_EQUALS:
            target_pc = postcond.value
            if opcode == 0x56: # JUMP
                return Predicate.peek_equals(0, target_pc)
            if opcode == 0x57: # JUMPI
                if target_pc == instr.next_pc:
                    return Predicate.true_pred()
                else:
                    return Predicate.peek_equals(0, target_pc)
            if instr.next_pc == target_pc:
                return Predicate.true_pred()
            return Predicate.false_pred()

        if postcond.pred_type == PredicateType.PEEK_EQUALS:
            k = postcond.stack_index
            v = postcond.stack_value

            if opcode == 0x56:
                return Predicate.peek_equals(k + 1, v)
            elif opcode == 0x57:
                return Predicate.peek_equals(k + 2, v)
            elif opcode == 0x50:
                return Predicate.peek_equals(k + 1, v)
            elif opcode == 0x5F: # PUSH0 pushes unknown
                if k == 0:
                    return Predicate.false_pred()
                return Predicate.peek_equals(k - 1, v)
            elif 0x60 <= opcode <= 0x7F: # PUSH1 to PUSH32
                if k == 0:
                    if instr.immediate == v:
                        return Predicate.true_pred()
                    return Predicate.false_pred()
                return Predicate.peek_equals(k - 1, v)
            elif 0x80 <= opcode <= 0x8F: # DUP1 to DUP16
                depth = get_dup_depth(opcode)
                if k == 0:
                    return Predicate.peek_equals(depth - 1, v)
                return Predicate.peek_equals(k - 1, v)
            elif 0x90 <= opcode <= 0x9F: # SWAP1 to SWAP16
                depth = get_swap_depth(opcode)
                if k == 0:
                    return Predicate.peek_equals(depth, v)
                elif k == depth:
                    return Predicate.peek_equals(0, v)
                else:
                    return Predicate.peek_equals(k, v)
            elif opcode == 0x5B:
                return Predicate.peek_equals(k, v)
            
            info = get_opcode_info(opcode)
            if info:
                if k < info.stack_ouput: # unknown value 
                    return Predicate.false_pred()
                return Predicate.peek_equals(k - info.stack_output + info.stack_input, v)
            
            return postcond

        if postcond.pred_type == PredicateType.AND:
            preconds = [WeakestPrecondition.wpre_condition(instr, child) for child in postcond.children]
            return Predicate.and_pred(preconds)
        
        return postcond
    
    @staticmethod
    def wpre_sequence(instructions: List[Instruction], postcond: Predicate) -> Predicate:
        current_pred = postcond
        for instr in reversed(instructions):
            current_pred = WeakestPrecondition.wpre_instruction(instr, current_pred)
        return current_pred

def check_invariant(instructions: List[Instruction], predicate: Predicate, initial_stack: List[StackElement]) -> bool:
    state = AbstractState(
        pc = instructions[0].pc if instructions else 0,
        stack = list(initial_stack)
    )
    final_state = AbstractSemantics.execute_sequence(state, instructions)

    if predicate.pred_type == PredicateType.TRUE:
        return True
    if predicate.pred_type == PredicateType.FALSE:
        return False
    if predicate.pred_type == PredicateType.PC_EQUALS:
        return final_state.pc == predicate.value
    if predicate.pred_type == PredicateType.PEEK_EQUALS:
        k = predicate.stack_index
        v = predicate.stack_value
        actual = final_state.peek(k)
        return actual == v
    if predicate.pred_type == PredicateType.AND:
        return all(check_invariant(instructions, child, initial_stack) for child in predicate.children)
        
    return False
            
