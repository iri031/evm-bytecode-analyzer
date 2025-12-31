# EVM Bytecode Analyzer
EVM bytecode disassembler with control flow graph construction using abstract interpretation and weakest precondition analysis, following the [thesis](https://www.researchgate.net/publication/329701188_Automated_Control_Flow_Reconstruction_from_Assembler_Programs) . The generated CFG is used for static analysis of bytecode to detect vulnerabilites like Reentrancy. 
- **Bytecode Disassembly**: Parse raw EVM bytecode into human-readable instructions.
- **Abstract Interpretation**: Track stack contents to determine dynamic JUMP targets.
- **Weakest Precondition Analysis**: Detects loops using semantically sound criteria, with invariant detection.
- **CFG Construction**: Build precise cfg.
- **Minimize CFG**: Minimize CFG using the equivalence of state automata.
- **Reentrancy detection**: CFG-based vulnerability analysis for reentrancy patterns.
    - CALL followed by SSTORE on reachable path.
    - State changes after delegatecall.
    - Detects lock/unlock patterns with reentrancy guards.
- **DOT Export**: Graphviz visualizations.

### Example run:
- For cfg and disassembly:
```bash
python main.py 60015415601057600080fd5b600160015560006000600060006000335af16000600055600060015500
```
- For reentrancy analysis along wih disassembly and cfg:
```bash
python main.py -r 60015415601057600080fd5b600160015560006000600060006000335af16000600055600060015500
```
![alt text](<images/Screenshot 2025-12-31 at 10.39.32 PM.png>)
![alt text](<images/Screenshot 2025-12-31 at 10.40.21 PM.png>)
![alt text](<images/Screenshot 2025-12-31 at 10.41.13 PM.png>)