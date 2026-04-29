def log_alert(message):
    with open("data/alerts.log", "a") as f:
        f.write(message + "\n")
