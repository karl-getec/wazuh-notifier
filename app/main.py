from datetime import datetime, timedelta, timezone

from config import Config
from mail import MailClient
from formatter import AlertFormatter
from opensearch import OpenSearchClient
from policy import NotificationPolicy


def main():

    print("=" * 60)
    print("Iniciando Wazuh Notifier")
    print("=" * 60)

    config = Config()

    print(f"OpenSearch Host : {config.opensearch['host']}")
    print(f"OpenSearch Port : {config.opensearch['port']}")

    client = OpenSearchClient(config)
    mail = MailClient(config)
    formatter = AlertFormatter()

    policy = NotificationPolicy(
        rules=config.notifications.get("rules", []),
        critical_paths=config.notifications.get("critical_paths", [])
    )

    timestamp = (
        datetime.now(timezone.utc)
        - timedelta(minutes=config.polling["interval"])
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    alerts = client.get_alerts_since(timestamp)

    print()
    print(f"{len(alerts)} alertas encontrados")
    print()

    for alert in alerts:

        if not policy.should_notify(alert):
            continue

        formatter.print_summary(alert)

        subject, body = formatter.format(alert)

        mail.send(subject, body)

    print()
    print("Finalizado com sucesso.")


if __name__ == "__main__":
    main()