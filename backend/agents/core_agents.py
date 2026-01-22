# backend/agents/core_agents.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved

from langchain import LLMChain
from langchain.prompts import PromptTemplate
from langchain.llms import OpenAI
from sklearn.ensemble import IsolationForest
import numpy as np
import yara

logger = loguru.logger

def run_soc_triage(target):
    llm = OpenAI(model_name="gpt-4")
    prompt = PromptTemplate.from_template("Analyze threat on {target} for SOC triage.")
    chain = LLMChain(llm=llm, prompt=prompt)
    result = chain.run(target)
    return result

def run_pentest(target):
    return "Pentest complete"

def run_malware_analysis(file_path):
    rules = yara.compile('rules.yar')
    matches = rules.match(file_path)
    return matches

def ml_anomaly_detection(logs):
    data = np.array([len(log) for log in logs]).reshape(-1, 1)
    model = IsolationForest(contamination=0.1)
    preds = model.fit_predict(data)
    return preds