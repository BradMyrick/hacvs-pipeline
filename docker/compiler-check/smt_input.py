import json
print(json.dumps({"language": "Solidity", "sources": {"src/Counter.sol": {"urls": ["src/Counter.sol"]}},
                  "settings": {"modelChecker": {"engine": "chc", "solvers": ["z3"], "targets": ["assert", "underflow", "overflow", "divByZero"],
                                                "timeout": 20000, "showUnproved": True, "showUnsupported": True},
                               "outputSelection": {"*": {"*": ["abi"]}}}}))
