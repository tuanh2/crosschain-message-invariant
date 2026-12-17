# CrossChainMessageInvariant

An Intelligent Contract on **GenLayer** that verifies semantic and economic parity between heterogeneous cross-chain bridge dispatch specs and destination execution handlers (catching decimal-scaling exploits, asset-identity drift, recipient truncation, and missing replay nonces).

## Deployed Contract (StudioNet)

| Field | Value |
| :--- | :--- |
| **Network** | `StudioNet` (Chain ID `61999`) |
| **Contract Address** | `0x5f5cCaF70C4B72B4e5b50c059c0D2D5859b94782` |
| **Deployer Address** | `0x6A6916cFe543A8eCA9fC62981C407d4eB997D775` |
| **Deploy Tx Hash** | `0xac3e4cebafe92dd2cc8cd795e845bf2ea92df3dc9534e2a119aff3bdb8e5fe4a` |
| **Consensus Status** | `ACCEPTED` |

## Local Verification

```powershell
pip install -r requirements.txt
$env:PYTHONUTF8=1
genvm-lint check contracts/CrossChainMessageInvariant.py
pytest tests -v
```
