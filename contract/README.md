# What other repositories may rely on

The backend starts the runs of this repository and reads what they leave behind through files. `runs.json` names them, per route: the folder (the environment variable that names it), the file name, and a JSON Schema of the content.

- `request`: the file that asks for a run (`request.schema.json`). It may be empty: no options. The runners check the options again.
- `states`: what the file's ending says about the run. The Linux route takes the request out of the folder when it hands it over and reports the job in `status.json`; a request it refuses is moved to a folder beside it that the backend does not read.
- `result`, `receipt`, `rejection`, `status`, `purge`: the files the backend reads. A reader ignores fields it doesn't know.
- `artifacts`: further files beside the result. Each may be missing. Their content is not described here.
- `examples.json`: one example of each file, all values made up. The requests are what the backend writes; the rest is what the writers of this repository produce from made-up input (`python tests/test_contract.py --write-examples`).

Nested parts are described as far as a reader needs them; `report`, `ids`, `artifacts` and the like are only typed as a whole.

`version` is the version of everything in this folder. A new optional field or option raises the second number, and the sandbox is deployed before the backend offers it. Removing, renaming or retyping one raises the first, and the backend has to know it before the sandbox is deployed. No result carries a `contract_version` yet; one without it is 1.0. The `version` inside each file is that format's own and is not this one.

Not described: the host readiness report and image inventory (read by a probe outside these two repositories), and the lines of the live feed and connection streams.

`tests/test_contract.py` checks what the writers really write and what the runners accept. The backend pins a copy of these files and checks the types it writes and the fields it reads.
