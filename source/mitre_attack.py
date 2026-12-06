import customtkinter as ctk
import pandas as pd

EVENT_MITRE_MAP = {
    "login_fail": "T1110 - Brute Force",
    "port_scan": "T1046 - Network Service Discovery",
    "email_click": "T1566 - Phishing",
    "process_exec": "T1059 - Command & Scripting Interpreter",
    "file_access": "T1005 - Data from Local System",
}


def map_mitre_techniques(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    def resolve(row):
        if row.get("brute_force", False):
            return "T1110 - Brute Force (Confirmed)"
        if row.get("web_probe", False):
            return "T1190 - Exploit Public-Facing App"
        return EVENT_MITRE_MAP.get(str(row.get("event", "")), "None")

    df["mitre_id"] = df.apply(resolve, axis=1)
    return df


def show_mitre_window(parent):
    win = ctk.CTkToplevel(parent)
    win.title("MITRE ATT&CK")
    win.geometry("900x600")
    win.grab_set()

    title = ctk.CTkLabel(
        win,
        text="MITRE ATT&CK - Detected Techniques",
        font=("Segoe UI", 20, "bold")
    )
    title.pack(pady=15)

    box = ctk.CTkTextbox(win, width=850, height=450)
    box.pack(padx=20, pady=10)

    box.insert(
        "end",
        "T1110 - Brute Force\n"
        "T1190 - Exploit Public-Facing Application\n"
        "T1046 - Network Service Discovery\n"
        "T1566 - Phishing\n"
        "T1059 - Command and Scripting Interpreter\n"
        "T1005 - Data from Local System\n"
    )
    box.configure(state="disabled")
