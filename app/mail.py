
import smtplib
from email.message import EmailMessage


class MailClient:

    def __init__(self, config):
        self.config = config

    def send(
        self,
        subject: str,
        body: str,
        recipients: list[str]
    ) -> bool:

        smtp = self.config.smtp

        if not smtp["enabled"]:
            print("SMTP desabilitado.")
            return False

        recipients = list(dict.fromkeys(
            recipient.strip()
            for recipient in recipients
            if recipient and recipient.strip()
        ))

        if not recipients:
            print("Nenhum destinatário configurado. E-mail não enviado.")
            return False

        message = EmailMessage()

        message["From"] = smtp["sender"]
        message["To"] = ", ".join(recipients)
        message["Subject"] = subject

        message.set_content(body)

        with smtplib.SMTP(smtp["host"], smtp["port"]) as server:

            server.starttls()

            server.login(
                smtp["username"],
                smtp["password"]
            )

            server.send_message(message)

        print(
            f"E-mail enviado com sucesso para: {', '.join(recipients)}"
        )

        return True
