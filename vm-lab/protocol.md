# Memory Dump Collection Protocol

## Pre-requisites
- VirtualBox 7.x with Windows 10 VM (HOST-ONLY network)
- WinPmem at `C:\Tools\winpmem.exe` inside VM
- Volatility3 installed on host machine
- "Clean Baseline" snapshot saved

## Experiment Protocol

**Follow this EXACT sequence for every run. Consistency = reproducibility.**

### For Clean Baseline Dumps
1. Restore VM to "Clean Baseline" snapshot
2. Boot VM, wait **2 minutes** (let Windows settle)
3. Open Administrator CMD in VM
4. Run: `C:\Tools\winpmem.exe -o C:\Dumps\clean_XXX.dmp`
5. Copy dump to host: `data-collection/dumps/clean_XXX.dmp`
6. Restore snapshot

### For Infected Dumps
1. Restore VM to "Clean Baseline" snapshot
2. Boot VM, wait **2 minutes**
3. Execute malware sample **as Administrator**
4. Wait **3–5 minutes** (let malware fully inject into processes)
5. Open Administrator CMD
6. Run: `C:\Tools\winpmem.exe -o C:\Dumps\[family]_XXX.dmp`
7. Copy dump to host: `data-collection/dumps/[family]_XXX.dmp`
8. **Restore snapshot immediately**

## Naming Convention
```
clean_001.dmp           ← clean baseline
clean_002.dmp           ← another clean baseline
asyncrat_001.dmp        ← infected, AsyncRAT sample 1
formbook_001.dmp        ← infected, Formbook sample 1
```

## Target Dataset
| Category | Count |
|----------|-------|
| Clean dumps | 15–20 |
| Per malware family | 8–10 |
| Families | 3–4 (AsyncRAT, Formbook, AgentTesla, NjRAT) |
| **Total** | **40–60 dumps** |

## Malware Sources
- MalwareBazaar: https://bazaar.abuse.ch
- Tags: `asyncrat`, `agenttesla`, `formbook`, `njrat`, `remcos`
- ZIP password: `infected`
- **NEVER unzip on host machine**

## Safety Rules
⚠️ These are real malware. Follow strictly:
- VM network must be HOST-ONLY
- Never run samples outside the VM
- Restore snapshot between EVERY run
- Never transfer unzipped malware to host
