from dataclasses import dataclass
@dataclass
class Task:
    intent:str
    target_id:str|None=None
    time_scope:str="CURRENT"
    required_evidence:bool=True
    abstention_allowed:bool=True
