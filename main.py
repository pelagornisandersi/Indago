import customtkinter as ctk
from scanner import (
    calculate_score,
    get_ssl_info,
    get_issuer_name
)
from vt_checker import scan_url
from vt_checker import classify_risk
from tkinter import filedialog
from file_checker import scan_file
from file_checker import classify_file_risk
from history import (
    init_db,
    save_scan,
    get_history
)
import threading

selected_file = ""

ctk.set_appearance_mode("dark")

app = ctk.CTk()
app.title("Indago")
app.geometry("900x600")

init_db()

title = ctk.CTkLabel(
    app,
    text="Indago",
    font=("chesna grotesk", 28, "bold")
)
title.pack(pady=20)

def choose_file():

    global selected_file

    selected_file = filedialog.askopenfilename()

    if selected_file:
        result_box.delete("1.0", "end")
        result_box.insert(
            "end",
            f"Selected File:\n{selected_file}"
        )

def scan_selected_file():

    global selected_file

    if not selected_file:
        result_box.delete("1.0", "end")
        result_box.insert(
            "end",
            "Please choose a file first."
        )
        return

    results = scan_file(selected_file)

    risk = classify_file_risk(results)

    result_box.delete("1.0", "end")

    result_box.insert(
        "end",
        f"File: {selected_file}\n\n"
    )

    result_box.insert(
        "end",
        f"Risk Level: {risk}\n\n"
    )

    result_box.insert(
        "end",
        f"Malicious: {results['malicious']}\n"
    )

    result_box.insert(
        "end",
        f"Suspicious: {results['suspicious']}\n"
    )

    result_box.insert(
        "end",
        f"Harmless: {results['harmless']}\n"
    )

url_entry = ctk.CTkEntry(
    app,
    width=500,
    placeholder_text="Enter URL..."
)
url_entry.pack(pady=10)

progress_bar = ctk.CTkProgressBar(app)

progress_bar.pack(
    pady=10,
    padx=20,
    fill="x"
)

progress_bar.set(0)

status_label = ctk.CTkLabel(
    app,
    text="Ready"
)

status_label.pack()

def run_scan():


    result_box.delete(
    "1.0",
    "end"
    )

    progress_bar.set(0)

    status_label.configure(
    text="Scanning..."
    )

    progress_bar.set(0.1)

    url = url_entry.get().strip()

    score, warnings, age, ssl_data, redirect_chain, domain_info = calculate_score(url)

    progress_bar.set(0.4)

    vt_results = scan_url(url)

    if vt_results is None:

        result_box.insert(
            "end",
            "VirusTotal scan failed.\n"
        )

        risk = "UNKNOWN"

    else:

        risk = classify_risk(vt_results)

    
    progress_bar.set(0.7)

    save_scan(
        url,
        score,
        risk
    )

    
    progress_bar.set(1.0)
    result_box.delete("1.0", "end")

    result_box.insert(
        "end",
        f"Security Score: {score}/100\n\n"
    )

    if age:
        result_box.insert(
            "end",
            f"Domain Age: {age} days\n\n"
        )

    if ssl_data:

        cert = get_ssl_info(url)

        issuer = get_issuer_name(cert)

        result_box.insert(
            "end",
            f"SSL Issuer: {issuer}\n"
        )

        result_box.insert(
            "end",
            f"Days Until Expiry: {ssl_data['days_remaining']}\n\n"
        )
    
    if redirect_chain:

        result_box.insert(
            "end",
            "Redirect Chain:\n"
        )

        for index, link in enumerate(
            redirect_chain,
            start=1
        ):

            result_box.insert(
                "end",
                f"{index}. {link}\n"
            )

        result_box.insert(
            "end",
            f"\nRedirect Count: {len(redirect_chain)-1}\n\n"
        )



    result_box.insert(
        "end",
        f"VirusTotal Risk: {risk}\n\n"
    )

    if vt_results:

        result_box.insert(
            "end",
            f"Malicious: {vt_results['malicious']}\n"
        )

        result_box.insert(
            "end",
            f"Suspicious: {vt_results['suspicious']}\n"
        )

        result_box.insert(
            "end",
            f"Harmless: {vt_results['harmless']}\n\n"
        )


    if domain_info:

        result_box.insert(
            "end",
            "Domain Intelligence\n"
        )

        result_box.insert(
            "end",
            f"Registrar: {domain_info['registrar']}\n"
        )

        result_box.insert(
            "end",
            f"Country: {domain_info['country']}\n"
        )

        if domain_info["creation_date"]:

            result_box.insert(
                "end",
                f"Created: "
                f"{domain_info['creation_date'].date()}\n"
            )

        if domain_info["expiration_date"]:

            result_box.insert(
                "end",
                f"Expires: "
                f"{domain_info['expiration_date'].date()}\n"
            )

        result_box.insert(
            "end",
            "\n"
        )


    if warnings:

        result_box.insert(
            "end",
            "Warnings:\n"
        )

        for warning in warnings:

            result_box.insert(
                "end",
                f"• {warning}\n"
            )

    else:

        result_box.insert(
            "end",
            "No major issues detected."
        )
    status_label.configure(
    text="Scan Complete"
    )


def show_history():

    history_window = ctk.CTkToplevel(app)

    history_window.title("Scan History")

    history_window.geometry("700x400")

    history_box = ctk.CTkTextbox(
        history_window,
        width=650,
        height=350
    )

    history_box.pack(
        padx=20,
        pady=20
    )

    scans = get_history()

    for url, score, risk, date in scans:

        history_box.insert(
            "end",
            f"{date}\n"
            f"URL: {url}\n"
            f"Score: {score}\n"
            f"Risk: {risk}\n"
            f"{'-'*40}\n"
        )


result_box = ctk.CTkTextbox(
    app,
    width=600,
    height=250
)
result_box.pack(pady=20)

def scan():

    threading.Thread(
        target=run_scan,
        daemon=True
    ).start()

choose_btn = ctk.CTkButton(
    app,
    text="Choose File",
    command=choose_file
)

choose_btn.pack(pady=5)

file_scan_btn = ctk.CTkButton(
    app,
    text="Scan File",
    command=scan_selected_file
)

history_btn = ctk.CTkButton(
    app,
    text="View History",
    command=show_history
)

history_btn.pack(pady=10)

file_scan_btn.pack(pady=5)

scan_btn = ctk.CTkButton(
    app,
    text="Scan URL",
    command=scan
)


scan_btn.pack()

app.mainloop()