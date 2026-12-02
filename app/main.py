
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
        clients=config.notifications.get("clients", [])
    )

    timestamp = (
        datetime.now(timezone.utc)
        - timedelta(minutes=config.polling["interval"])
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    alerts = client.get_alerts_since(timestamp)

    print()
    print(f"{len(alerts)} alertas encontrados")
    print()

    notifications_sent = 0

    for alert in alerts:

        department = policy.get_department(alert)

        if not department:
            continue

        print(
            f"Cliente    : {department['client']}"
        )
        print(
            f"Departamento: {department['department']}"
        )

        formatter.print_summary(alert)

        subject, body = formatter.format(alert)

        body += (
            f"\n\nCliente: {department['client']}"
            f"\nDepartamento: {department['department']}"
        )

        if mail.send(
            subject,
            body,
            department["recipients"]
        ):
            notifications_sent += 1

    print()
    print(f"Notificações enviadas: {notifications_sent}")
    print("Finalizado com sucesso.")


if __name__ == "__main__":
    main()
