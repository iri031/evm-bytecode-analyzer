from dataclasses import dataclass, field
from typing import List, Optional, Dict, Set
from .disassembler import Instruction, Disassembler

@dataclass
class Segment:
    start_pc: int
    instructions: List[Instruction] = field(default_factory=list)
    is_jumpdest: bool = False
    exit_type: str = "FALL"

    @property
    def end_pc(self) -> int:
        if not self.instructions:
            return self.start_pc
        last_instr = self.instructions[-1]
        return last_instr.pc + last_instr.size
    
    @property
    def last_instruction(self) -> Optional[Instruction]:
        if not self.instructions:
            return None
        return self.instructions[-1]

    def __repr__(self):
        return f"Segment(0x{self.start_pc:04x}, {len(self.instructions)} instrs, exit={self.exit_type})"
    
    def __str__(self):
        lines = [f"Segment [0x{self.start_pc:04x}]"]
        for instr in self.instructions:
            if instr.immediate is not None:
                lines.append(f"  {instr.mnemonic} 0x{instr.immediate:x}")
            else:
                lines.append(f"  {instr.mnemonic}")
        return '\n'.join(lines)
    
    def __hash__(self):
        return hash((self.start_pc))
    
    def __eq__(self, other):
        if not isinstance(other, Segment):
            return False
        return self.start_pc == other.start_pc

class SegmentBuilder:
    TERMINATING_OPCODES = {
        0x00,
        0x56,
        0x57,
        0xF3,
        0xFD,
        0xFE,
        0xFF
    }

    EXIT_TYPE_MAP = {
        0x00: "STOP",
        0x56: "JUMP",
        0x57: "JUMPI",
        0xF3: "RETURN",
        0xFD: "REVERT",
        0xFE: "INVALID",
        0xFF: "SELFDESTRUCT"
    }

    def __init__(self, disassembler: Disassembler):
        self.disassembler = disassembler
        self.instructions = disassembler.instructions
        self.jumpdests = disassembler.jump_dests
        self.segments: Dict[int, Segment] = {}

    def build_segments(self) -> Dict[int, Segment]:
        if not self.instructions:
            return {}
        self.segments = {}

        segment_starts: Set[int] = {0}
        segment_starts.update(self.jumpdests)

        for instr in self.instructions:
            if instr.opcode == 0x57:
                next_pc = instr.next_pc
                if next_pc < len(self.disassembler.bytecode):
                    segment_starts.add(next_pc)
        
        sorted_starts = sorted(segment_starts)
        current_segment = None

        for instr in self.instructions:
            if instr.pc in segment_starts:
                if current_segment is not None:
                    self.segments[current_segment.start_pc] = current_segment
                current_segment = Segment(start_pc=instr.pc, instructions=[], is_jumpdest=(instr.opcode == 0x5B))
            if current_segment is not None:
                current_segment.instructions.append(instr)
                if instr.opcode in self.TERMINATING_OPCODES:
                    current_segment.exit_type = self.EXIT_TYPE_MAP.get(instr.opcode, "UNKNOWN")
                    self.segments[current_segment.start_pc] = current_segment
                    current_segment = None
        
        if current_segment is not None:
            current_segment.exit_type = "END"
            self.segments[current_segment.start_pc] = current_segment
        
        return self.segments
    
    def get_segments(self, pc: int) -> List[Segment]:
        return self.segments.get(pc)
    
    def get_segment_containing(self, pc: int) -> Optional[Segment]:
        for segment in self.segments.values():
            if segment.start_pc <= pc < segment.end_pc:
                return segment
        return None
    
    def get_jumpdest_segments(self) -> List[Segment]:
        return [seg for seg in self.segments.values() if seg.is_jumpdest]

    def print_segments(self) -> None:
        for pc in sorted(self.segments.keys()):
            segment = self.segments[pc]
            print(segment)
            print()
    
def build_segments(bytecode: bytes) -> Dict[int, Segment]:
    disassembler = Disassembler(bytecode)
    disassembler.disassemble()
    segment_builder = SegmentBuilder(disassembler)
    return segment_builder.build_segments()

def build_segments_from_hex(hex_string: str) -> Dict[int, Segment]:
    disassembler = Disassembler.from_hex(hex_string)
    disassembler.disassemble()
    segment_builder = SegmentBuilder(disassembler)
    return segment_builder.build_segments()