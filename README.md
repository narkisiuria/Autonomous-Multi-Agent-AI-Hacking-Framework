# Autonomous Multi Agent Hacking Framework Which Specializes in CTFs

![Python](https://img.shields.io/badge/Language-Python-yellow)
![LLM](https://img.shields.io/badge/Core-Multi--Agent%20LLM-purple)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%2F%20Docker-blue)
![Category](https://img.shields.io/badge/Category-AI%20Red%20Teaming%20%2F%20CTF-critical)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

An autonomous hacking system where LLM agents work together by following a leader agent to simulate red-team attacks and chain security flaws on their own.

## 🛠️ Repository Structure

*   **`leader_agent/`**: Contains the orchestrator agent responsible for planning, assigning tasks, and analyzing findings.
*   **`worker_agents/`**: Contains specialized agents (e.g., recon, exploitation, scanning) that execute specific commands.
*   **`run_agents_attack.py`**: The main entry point script to boot the framework and start a simulation.
*   **`tests/`**: Unit tests to ensure agent tools and communication channels function properly.

## 🚀 Getting Started

### 1. Prerequisites
* Python 3.10+
* Valid API keys for your chosen LLM provider (e.g., OpenAI, Anthropic)

### 2. Installation
Clone the repository and install the required dependencies:
```bash
git clone https://github.com
cd Autonomous-Multi-Agent-AI-Hacking-Framework
pip install -r requirements.txt
```

### 3. Usage
Run the main attack loop by executing the run script:
```bash
python run_agents_attack.py --target <TARGET_IP_OR_DOMAIN>
```

## ⚙️ How it Works

1. **Orchestration**: The **Leader Agent** breaks down the target environment into actionable tasks.
2. **Execution**: **Worker Agents** pick up tasks based on their specialization (e.g., port scanning, vulnerability validation).
3. **Chaining**: Findings from worker agents are passed back to the leader, which decides how to leverage the data to execute the next logical step in the attack chain.

## 🛑 Disclaimer

This project is created strictly for educational purposes, authorized red-teaming, and security research. Only use this framework against environments you own or have explicit, written permission to test.
