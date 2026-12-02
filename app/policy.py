
from fnmatch import fnmatch
from pathlib import PurePosixPath


class NotificationPolicy:

    def __init__(
        self,
        rules: list[int],
        clients: list[dict],
        ignore_patterns: list[str] | None = None
    ):
        self.rules = {int(rule) for rule in rules}
        self.clients = clients or []
        self.ignore_patterns = [
            pattern.casefold()
            for pattern in (ignore_patterns or [])
        ]

    @staticmethod
    def normalize_path(path: str) -> str:
        return (
            str(path or "")
            .replace("\\", "/")
            .rstrip("/")
            .casefold()
        )

    def is_ignored(self, path: str) -> bool:
        filename = PurePosixPath(
            self.normalize_path(path)
        ).name

        return any(
            fnmatch(filename, pattern)
            for pattern in self.ignore_patterns
        )

    def evaluate(self, alert: dict) -> tuple[dict | None, str]:
        source = alert.get("_source", {})
        rule_id = int(source.get("rule", {}).get("id", 0))

        if not self.rules or rule_id not in self.rules:
            return None, "rule"

        agent_id = str(
            source.get("agent", {}).get("id", "")
        ).strip()

        alert_path = self.normalize_path(
            source.get("syscheck", {}).get("path", "")
        )

        if not agent_id or not alert_path:
            return None, "missing_data"

        if self.is_ignored(alert_path):
            return None, "ignored"

        matches = []

        for client in self.clients:
            for department in client.get("departments", []):
                agents = {
                    str(agent).strip()
                    for agent in department.get("agents", [])
                }

                if agent_id not in agents:
                    continue

                for configured_path in department.get("paths", []):
                    base_path = self.normalize_path(configured_path)

                    if not base_path:
                        continue

                    if (
                        alert_path == base_path
                        or alert_path.startswith(base_path + "/")
                    ):
                        matches.append({
                            "client": client.get("name"),
                            "department": department.get("name"),
                            "recipients": department.get("recipients", [])
                        })

        if len(matches) > 1:
            raise ValueError(
                f"Alerta corresponde a múltiplas configurações: "
                f"agente={agent_id}, caminho={alert_path}"
            )

        if not matches:
            return None, "unmatched"

        return matches[0], "matched"

    def get_department(self, alert: dict) -> dict | None:
        department, _ = self.evaluate(alert)
        return department

    def should_notify(self, alert: dict) -> bool:
        return self.get_department(alert) is not None
