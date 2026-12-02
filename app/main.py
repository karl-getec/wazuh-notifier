
from collections import Counter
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
        clients=config.notifications.get("clients", []),
        ignore_patterns=config.notifications.get("ignore_patterns", [])
    )

    timestamp = (
        datetime.now(timezone.utc)
        - timedelta(minutes=config.polling["interval"])
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    alerts = client.get_alerts_since(timestamp)

    print()
    print(f"{len(alerts)} alertas encontrados")

    # Distribuição dos IDs das regras
    rule_counts = Counter(
        str(
            alert.get("_source", {})
            .get("rule", {})
            .get("id", "SEM_ID")
        )
        for alert in alerts
    )

    print("\nDistribuição dos IDs das regras:")

    for rule_id, count in rule_counts.most_common(20):
        print(f"Regra {rule_id}: {count} alertas")

    print()

    stats = {
        "rule": 0,
        "missing_data": 0,
        "ignored": 0,
        "unmatched": 0,
        "matched": 0,
        "sent": 0
    }

    for alert in alerts:

        department, reason = policy.evaluate(alert)
        stats[reason] += 1

        # Diagnóstico de alertas sem departamento compatível
        if reason == "unmatched":

            source = alert.get("_source", {})
            rule = source.get("rule", {})
            agent = source.get("agent", {})
            syscheck = source.get("syscheck", {})

            print("\n" + "=" * 60)
            print("ALERTA SEM ROTA")
            print("=" * 60)

            print(f"Regra ID       : {rule.get('id')}")
            print(f"Descrição      : {rule.get('description')}")
            print(f"Agente ID      : {agent.get('id')}")
            print(f"Agente nome    : {agent.get('name')}")
            print(f"Evento FIM     : {syscheck.get('event')}")
            print(f"Caminho        : {syscheck.get('path')}")

            print("=" * 60)

        if not department:
            continue

        print(f"Cliente     : {department['client']}")
        print(f"Departamento: {department['department']}")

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
            stats["sent"] += 1

    print()
    print("Resumo do processamento:")
    print(f"Descartados por regra          : {stats['rule']}")
    print(f"Descartados por dados ausentes : {stats['missing_data']}")
    print(f"Ignorados por padrão           : {stats['ignored']}")
    print(f"Sem departamento compatível    : {stats['unmatched']}")
    print(f"Alertas roteados               : {stats['matched']}")
    print(f"Notificações enviadas          : {stats['sent']}")

    print()
    print("Finalizado com sucesso.")


if __name__ == "__main__":
    main()
