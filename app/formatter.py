from datetime import datetime


class AlertFormatter:

    def format(self, alert: dict) -> tuple[str, str]:

        source = alert.get("_source", {})

        rule = source.get("rule", {})
        agent = source.get("agent", {})
        syscheck = source.get("syscheck", {})

        rule_id = rule.get("id", "-")
        level = rule.get("level", "-")
        description = rule.get("description", "-")
        agent_name = agent.get("name", "-")
        file_path = syscheck.get("path", "-")

        timestamp = self._format_timestamp(
            source.get("timestamp", "-")
        )

        subject = (
            f"🚨 [Level {level}] "
            f"{description} - {agent_name}"
        )

        body = f"""
🚨 WAZUH SECURITY ALERT
============================================================

RESUMO
------------------------------------------------------------
Rule ID       : {rule_id}
Severity      : {level}
Description   : {description}
Agent         : {agent_name}
Timestamp     : {timestamp}

ARQUIVO
------------------------------------------------------------
{file_path}

------------------------------------------------------------
Wazuh Notifier | GETEC Informática
"""

        return subject, body

    def print_summary(self, alert: dict):

        source = alert.get("_source", {})

        rule = source.get("rule", {})
        agent = source.get("agent", {})
        syscheck = source.get("syscheck", {})

        timestamp = self._format_timestamp(
            source.get("timestamp", "-")
        )

        print("=" * 60)

        print(f"Timestamp : {timestamp}")
        print(f"Rule      : {rule.get('id', '-')}")
        print(f"Severity  : {rule.get('level', '-')}")
        print(f"Descrição : {rule.get('description', '-')}")
        print(f"Agente    : {agent.get('name', '-')}")

        if syscheck:
            print(f"Arquivo   : {syscheck.get('path', '-')}")

    @staticmethod
    def _format_timestamp(timestamp: str) -> str:

        if not timestamp or timestamp == "-":
            return "-"

        try:
            return datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            ).strftime("%d/%m/%Y %H:%M:%S UTC")

        except (ValueError, AttributeError):
            return timestamp