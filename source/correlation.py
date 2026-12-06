from collections import deque
import pandas as pd

SUSPICIOUS_PATHS = ("/.env", "/wp-login.php", "../", "/etc/passwd", "/.git")


def correlate_events(df: pd.DataFrame, threshold: int = 5, window_sec: int = 60) -> pd.DataFrame:
    df = df.copy()
    if df.empty:
        df["brute_force"] = False
        df["web_probe"] = False
        df["correlated"] = False
        return df

    df["ip"] = df["ip"].fillna("unknown").astype(str) if "ip" in df.columns else "unknown"
    df["path"] = df["path"].fillna("").astype(str) if "path" in df.columns else ""
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    df["web_probe"] = df["path"].str.lower().apply(
        lambda p: any(sig in p for sig in SUSPICIOUS_PATHS)
    )

    df["brute_force"] = False
    ordered = df.sort_values("timestamp")
    windows: dict[str, deque] = {}

    for idx, row in ordered.iterrows():
        if row.get("event") != "login_fail" or pd.isna(row["timestamp"]):
            continue
        ip = row["ip"]
        ts = row["timestamp"].timestamp()
        dq = windows.setdefault(ip, deque())
        dq.append(ts)
        while dq and (ts - dq[0]) > window_sec:
            dq.popleft()
        if len(dq) >= threshold:
            df.at[idx, "brute_force"] = True

    df["correlated"] = df["brute_force"] | df["web_probe"]
    return df
