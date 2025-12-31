from dataclasses import dataclass
from typing import Optional

@dataclass
class OpcodeInfo:
    opcode: int
    mnemonic: str
    stack_input: int
    stack_output: int
    immediate_size: int = 0
    terminates: bool = False
    is_jump: bool = False

OPCODES = {
    0x00: OpcodeInfo(opcode=0x00, mnemonic="STOP", stack_input=0, stack_output=0, terminates=True),
    0x01: OpcodeInfo(opcode=0x01, mnemonic="ADD", stack_input=2, stack_output=1),
    0x02: OpcodeInfo(opcode=0x02, mnemonic="MUL", stack_input=2, stack_output=1),
    0x03: OpcodeInfo(opcode=0x03, mnemonic="SUB", stack_input=2, stack_output=1),
    0x04: OpcodeInfo(opcode=0x04, mnemonic="DIV", stack_input=2, stack_output=1),
    0x05: OpcodeInfo(opcode=0x05, mnemonic="SDIV", stack_input=2, stack_output=1),
    0x06: OpcodeInfo(opcode=0x06, mnemonic="MOD", stack_input=2, stack_output=1),
    0x07: OpcodeInfo(opcode=0x07, mnemonic="SMOD", stack_input=2, stack_output=1),
    0x08: OpcodeInfo(opcode=0x08, mnemonic="ADDMOD", stack_input=3, stack_output=1),
    0x09: OpcodeInfo(opcode=0x09, mnemonic="MULMOD", stack_input=3, stack_output=1),
    0x0A: OpcodeInfo(opcode=0x0A, mnemonic="EXP", stack_input=2, stack_output=1),
    0x0B: OpcodeInfo(opcode=0x0B, mnemonic="SIGNEXTEND", stack_input=2, stack_output=1),

    0x10: OpcodeInfo(opcode=0x10, mnemonic="LT", stack_input=2, stack_output=1),
    0x11: OpcodeInfo(opcode=0x11, mnemonic="GT", stack_input=2, stack_output=1),
    0x12: OpcodeInfo(opcode=0x12, mnemonic="SLT", stack_input=2, stack_output=1),
    0x13: OpcodeInfo(opcode=0x13, mnemonic="SGT", stack_input=2, stack_output=1),
    0x14: OpcodeInfo(opcode=0x14, mnemonic="EQ", stack_input=2, stack_output=1),
    0x15: OpcodeInfo(opcode=0x15, mnemonic="ISZERO", stack_input=1, stack_output=1),
    0x16: OpcodeInfo(opcode=0x16, mnemonic="AND", stack_input=2, stack_output=1),
    0x17: OpcodeInfo(opcode=0x17, mnemonic="OR", stack_input=2, stack_output=1),
    0x18: OpcodeInfo(opcode=0x18, mnemonic="XOR", stack_input=2, stack_output=1),
    0x19: OpcodeInfo(opcode=0x19, mnemonic="NOT", stack_input=1, stack_output=1),
    0x1A: OpcodeInfo(opcode=0x1A, mnemonic="BYTE", stack_input=2, stack_output=1),
    0x1B: OpcodeInfo(opcode=0x1B, mnemonic="SHL", stack_input=2, stack_output=1),
    0x1C: OpcodeInfo(opcode=0x1C, mnemonic="SHR", stack_input=2, stack_output=1),
    0x1D: OpcodeInfo(opcode=0x1D, mnemonic="SAR", stack_input=2, stack_output=1),

    0x20: OpcodeInfo(opcode=0x20, mnemonic="SHA3", stack_input=2, stack_output=1),

    0x30: OpcodeInfo(opcode=0x30, mnemonic="ADDRESS", stack_input=0, stack_output=1),
    0x31: OpcodeInfo(opcode=0x31, mnemonic="BALANCE", stack_input=1, stack_output=1),
    0x32: OpcodeInfo(opcode=0x32, mnemonic="ORIGIN", stack_input=0, stack_output=1),
    0x33: OpcodeInfo(opcode=0x33, mnemonic="CALLER", stack_input=0, stack_output=1),
    0x34: OpcodeInfo(opcode=0x34, mnemonic="CALLVALUE", stack_input=0, stack_output=1),
    0x35: OpcodeInfo(opcode=0x35, mnemonic="CALLDATALOAD", stack_input=1, stack_output=1),
    0x36: OpcodeInfo(opcode=0x36, mnemonic="CALLDATASIZE", stack_input=0, stack_output=1),
    0x37: OpcodeInfo(opcode=0x37, mnemonic="CALLDATACOPY", stack_input=3, stack_output=0),
    0x38: OpcodeInfo(opcode=0x38, mnemonic="CODESIZE", stack_input=0, stack_output=1),
    0x39: OpcodeInfo(opcode=0x39, mnemonic="CODECOPY", stack_input=3, stack_output=0),
    0x3A: OpcodeInfo(opcode=0x3A, mnemonic="GASPRICE", stack_input=0, stack_output=1),
    0x3B: OpcodeInfo(opcode=0x3B, mnemonic="EXTCODESIZE", stack_input=1, stack_output=1),
    0x3C: OpcodeInfo(opcode=0x3C, mnemonic="EXTCODECOPY", stack_input=4, stack_output=0),
    0x3D: OpcodeInfo(opcode=0x3D, mnemonic="RETURNDATASIZE", stack_input=0, stack_output=1),
    0x3E: OpcodeInfo(opcode=0x3E, mnemonic="RETURNDATACOPY", stack_input=3, stack_output=0),
    0x3F: OpcodeInfo(opcode=0x3F, mnemonic="EXTCODEHASH", stack_input=1, stack_output=1),

    0x40: OpcodeInfo(opcode=0x40, mnemonic="BLOCKHASH", stack_input=1, stack_output=1),
    0x41: OpcodeInfo(opcode=0x41, mnemonic="COINBASE", stack_input=0, stack_output=1),
    0x42: OpcodeInfo(opcode=0x42, mnemonic="TIMESTAMP", stack_input=0, stack_output=1),
    0x43: OpcodeInfo(opcode=0x43, mnemonic="NUMBER", stack_input=0, stack_output=1),
    0x44: OpcodeInfo(opcode=0x44, mnemonic="PREVRANDAO", stack_input=0, stack_output=1),
    0x45: OpcodeInfo(opcode=0x45, mnemonic="GASLIMIT", stack_input=0, stack_output=1),
    0x46: OpcodeInfo(opcode=0x46, mnemonic="CHAINID", stack_input=0, stack_output=1),
    0x47: OpcodeInfo(opcode=0x47, mnemonic="SELFBALANCE", stack_input=0, stack_output=1),
    0x48: OpcodeInfo(opcode=0x48, mnemonic="BASEFEE", stack_input=0, stack_output=1),

    0x50: OpcodeInfo(opcode=0x50, mnemonic="POP", stack_input=1, stack_output=0),
    0x51: OpcodeInfo(opcode=0x51, mnemonic="MLOAD", stack_input=1, stack_output=1),
    0x52: OpcodeInfo(opcode=0x52, mnemonic="MSTORE", stack_input=2, stack_output=0),
    0x53: OpcodeInfo(opcode=0x53, mnemonic="MSTORE8", stack_input=2, stack_output=0),
    0x54: OpcodeInfo(opcode=0x54, mnemonic="SLOAD", stack_input=1, stack_output=1),
    0x55: OpcodeInfo(opcode=0x55, mnemonic="SSTORE", stack_input=2, stack_output=0),
    0x56: OpcodeInfo(opcode=0x56, mnemonic="JUMP", stack_input=1, stack_output=0, is_jump=True),
    0x57: OpcodeInfo(opcode=0x57, mnemonic="JUMPI", stack_input=2, stack_output=0, is_jump=True),
    0x58: OpcodeInfo(opcode=0x58, mnemonic="PC", stack_input=0, stack_output=1),
    0x59: OpcodeInfo(opcode=0x59, mnemonic="MSIZE", stack_input=0, stack_output=1),
    0x5A: OpcodeInfo(opcode=0x5A, mnemonic="GAS", stack_input=0, stack_output=1),
    0x5B: OpcodeInfo(opcode=0x5B, mnemonic="JUMPDEST", stack_input=0, stack_output=0),

    0x5F: OpcodeInfo(opcode=0x5F, mnemonic="PUSH0", stack_input=0, stack_output=1, immediate_size=0),

    0xA0: OpcodeInfo(opcode=0xA0, mnemonic="LOG0", stack_input=2, stack_output=0),
    0xA1: OpcodeInfo(opcode=0xA1, mnemonic="LOG1", stack_input=3, stack_output=0),
    0xA2: OpcodeInfo(opcode=0xA2, mnemonic="LOG2", stack_input=4, stack_output=0),
    0xA3: OpcodeInfo(opcode=0xA3, mnemonic="LOG3", stack_input=5, stack_output=0),
    0xA4: OpcodeInfo(opcode=0xA4, mnemonic="LOG4", stack_input=6, stack_output=0),

    0xF0: OpcodeInfo(opcode=0xF0, mnemonic="CREATE", stack_input=3, stack_output=1),
    0xF1: OpcodeInfo(opcode=0xF1, mnemonic="CALL", stack_input=7, stack_output=1),
    0xF2: OpcodeInfo(opcode=0xF2, mnemonic="CALLCODE", stack_input=7, stack_output=1),
    0xF3: OpcodeInfo(opcode=0xF3, mnemonic="RETURN", stack_input=2, stack_output=0, terminates=True),
    0xF4: OpcodeInfo(opcode=0xF4, mnemonic="DELEGATECALL", stack_input=6, stack_output=1),
    0xF5: OpcodeInfo(opcode=0xF5, mnemonic="CREATE2", stack_input=4, stack_output=1),
    0xFA: OpcodeInfo(opcode=0xFA, mnemonic="STATICCALL", stack_input=6, stack_output=1),
    0xFD: OpcodeInfo(opcode=0xFD, mnemonic="REVERT", stack_input=2, stack_output=0, terminates=True),
    0xFE: OpcodeInfo(opcode=0xFE, mnemonic="INVALID", stack_input=0, stack_output=0, terminates=True),
    0xFF: OpcodeInfo(opcode=0xFF, mnemonic="SELFDESTRUCT", stack_input=1, stack_output=0, terminates=True),
}

for i in range(1, 33):
    opcode = 0x5F + i
    OPCODES[opcode] = OpcodeInfo(
        opcode=opcode,
        mnemonic=f"PUSH{i}",
        stack_input=0,
        stack_output=1,
        immediate_size=i
    )

for i in range(1, 17):
    opcode = 0x7F + i
    OPCODES[opcode] = OpcodeInfo(
        opcode=opcode,
        mnemonic=f"DUP{i}",
        stack_input=i,
        stack_output=i + 1
    )

for i in range(1, 17):
    opcode = 0x8F + i
    OPCODES[opcode] = OpcodeInfo(
        opcode=opcode,
        mnemonic=f"SWAP{i}",
        stack_input=i + 1,
        stack_output=i + 1
    )

def get_opcode_info(opcode: int) -> Optional[OpcodeInfo]:
    return OPCODES.get(opcode)

def is_push_opcode(opcode: int) -> bool:
    return 0x5F <= opcode <= 0x7F 

def is_dup_opcode(opcode: int) -> bool:
    return 0x80 <= opcode <= 0x8F

def is_swap_opcode(opcode: int) -> bool:
    return 0x90 <= opcode <= 0x9F

def get_push_size(opcode: int) -> int:
    if is_push_opcode(opcode):
        return opcode - 0x5F
    return 0

def get_dup_depth(opcode: int) -> int:
    if is_dup_opcode(opcode):
        return opcode - 0x7F
    return 0

def get_swap_depth(opcode: int) -> int:
    if is_swap_opcode(opcode):
        return opcode - 0x8F
    return 0