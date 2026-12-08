# T08: ACL Synthesis & Conflict Detection
Offline educational prototype. Controlled English policy is converted to JSON using a deterministic parser, not an AI model. IPv4, TCP/UDP, exact destination ports, first-match ordering. Pairwise overlap analysis flags potential conflicts, shadowing and redundancy candidates. It does not establish full policy correctness or apply rules to a real network.

## Run (Windows CMD)
```
python -m pip install -r requirements.txt
python -m unittest -v
python -m streamlit run app.py
```
Select one of five built-in scenarios and click Generate & Analyze. Addresses are documentation-only examples. No credentials required.

## Limitations
No AI API, Mininet, OpenFlow or multi-rule coverage analysis. Findings are pairwise candidates, not proof of global reachability. Future work: structured AI output validation and virtual network evaluation.
