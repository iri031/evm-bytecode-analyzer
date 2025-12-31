from dataclasses import dataclass
from typing import List, Optional, Set
from .opcodes import get_opcode_info, OpcodeInfo, OPCODES 

@dataclass
class Instruction:
    pc: int 
    opcode: int
    mnemonic: str
    immediate: Optional[int] = None
    immediate_size: int = 0

    @property
    def size(self) -> int:
        return 1 + self.immediate_size

    @property
    def next_pc(self) -> int:
        return self.pc + self.size

    def __str__(self) -> str:
        if self.immediate is not None:
            return f"0x{self.pc:04x}: {self.mnemonic} 0x{self.immediate:x}"
        return f"0x{self.pc:04x}: {self.mnemonic}"

    def __repr__(self) -> str:
        return self.__str__()

class Disassembler:
    def __init__(self, bytecode: bytes):
        self.bytecode = bytecode
        self.instructions: List[Instruction] = []
        self.jump_dests: Set[int] = set()
        self.pc_to_instruction: dict[int, Instruction] = {}

    @classmethod
    def from_hex(cls, hex_string: str) -> 'Disassembler':
        if hex_string.startswith("0x") or hex_string.startswith("0X"):
            hex_string = hex_string[2:]
        bytecode = bytes.fromhex(hex_string)
        return cls(bytecode)

    def disassemble(self) -> List[Instruction]:
        self.instructions = []
        self.jump_dests = set()
        self.pc_to_instruction = {}

        pc = 0
        bytecode_length = len(self.bytecode)

        while pc < bytecode_length:
            opcode = self.bytecode[pc]
            opcode_info = get_opcode_info(opcode)

            if opcode_info is None:
                instr = Instruction(pc=pc, opcode=opcode, mnemonic=f"UNKNOWN(0x{opcode:02x})", immediate=None, immediate_size=0)
                self.instructions.append(instr)
                self.pc_to_instruction[pc] = instr
                pc += 1
                continue

            immediate = None
            immediate_size = opcode_info.immediate_size

            if immediate_size > 0:
                immediate_bytes = self.bytecode[pc + 1: pc + 1 + immediate_size]
                if len(immediate_bytes) < immediate_size:
                    immediate_bytes = immediate_bytes + bytes(immediate_size - len(immediate_bytes))
                immediate = int.from_bytes(immediate_bytes, byteorder='big')

            instr = Instruction(
                pc=pc,
                opcode=opcode,
                mnemonic=opcode_info.mnemonic,
                immediate=immediate,
                immediate_size=immediate_size
            )

            self.instructions.append(instr)
            self.pc_to_instruction[pc] = instr

            if opcode == 0x5B:
                self.jump_dests.add(pc)
            
            pc += instr.size

        return self.instructions

    def print_disassembly(self):
        if not self.instructions:
            self.disassemble()
        for instr in self.instructions:
            print(instr)

    def get_disassembly_text(self) -> str:
        if not self.instructions:
            self.disassemble()
        return "\n".join(str(instr) for instr in self.instructions)

def disassemble_bytecode(bytecode: bytes) -> List[Instruction]:
    disassembler = Disassembler(bytecode)
    return disassembler.disassemble()

def disassemble_hex(hex_string: str) -> List[Instruction]:
    disassembler = Disassembler.from_hex(hex_string)
    return disassembler.disassemble()