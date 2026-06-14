"""
fim_gui.py
==========
File Integrity Monitoring Tool with PKI - Main Application (GUI)

A desktop application that lets a user:
    * Manage a small in-house PKI (issue / revoke per-user certificates)
    * Register files into a digitally-signed integrity baseline
    * Monitor folders in real time for unauthorized changes
    * View structured + encrypted audit logs and export CSV reports
    * Visualise file-activity statistics on a live dashboard

Author : Dijan Ghale
Version: 2.0.0
"""

import os
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from datetime import datetime

from watchdog.observers import Observer
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

import config
from pki_manager import PKIManager
from signer import Signer
from db_manager import DBManager
from log_manager import LogManager, LEVEL_INFO, LEVEL_ALERT, LEVEL_WARNING
from realtime_monitor import FIMEventHandler


# =============================================================================
# Main Application
# =============================================================================
class FIMApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{config.APP_NAME} v{config.APP_VERSION} — by {config.AUTHOR}")
        self.root.geometry("1000x680")
        self.root.minsize(900, 600)

        # Core components -----------------------------------------------
        self.pki = PKIManager()
        self.signer = Signer(self.pki)
        self.db = DBManager()
        self.logger = LogManager()

        self.observer = None
        self.monitor_thread = None
        self.monitoring_active = False
        self.scan_thread_running = False

        # Style -------------------------------------------------------
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=[12, 6])
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

        # Notebook ------------------------------------------------------
        self.tabs = ttk.Notebook(self.root)
        self.tabs.pack(fill="both", expand=True)

        self.home_tab = ttk.Frame(self.tabs)
        self.users_tab = ttk.Frame(self.tabs)
        self.baseline_tab = ttk.Frame(self.tabs)
        self.monitor_tab = ttk.Frame(self.tabs)
        self.logs_tab = ttk.Frame(self.tabs)
        self.dashboard_tab = ttk.Frame(self.tabs)
        self.about_tab = ttk.Frame(self.tabs)

        self.tabs.add(self.home_tab, text="🏠  Home")
        self.tabs.add(self.users_tab, text="👤  PKI / Users")
        self.tabs.add(self.baseline_tab, text="🗂️  Baseline")
        self.tabs.add(self.monitor_tab, text="🖥️  Monitor")
        self.tabs.add(self.logs_tab, text="📄  Logs")
        self.tabs.add(self.dashboard_tab, text="📊  Dashboard")
        self.tabs.add(self.about_tab, text="ℹ️  About")

        self.build_home_tab()
        self.build_users_tab()
        self.build_baseline_tab()
        self.build_monitor_tab()
        self.build_logs_tab()
        self.build_dashboard_tab()
        self.build_about_tab()

        # Status bar ------------------------------------------------------
        self.status_var = tk.StringVar(value="Ready.")
        status_bar = ttk.Label(self.root, textvariable=self.status_var,
                                relief="sunken", anchor="w")
        status_bar.pack(fill="x", side="bottom")

        # Periodic background integrity scan ------------------------------
        self._start_periodic_scan()

        # Poll for real-time alerts -----------------------------------
        self.root.after(1000, self._poll_alerts)

        # Clean shutdown
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # =========================================================================
    # HOME TAB
    # =========================================================================
    def build_home_tab(self):
        frame = self.home_tab

        title = tk.Label(frame, text="🔐 File Integrity Monitoring Tool",
                          font=("Segoe UI", 22, "bold"))
        title.pack(pady=(40, 5))

        subtitle = tk.Label(frame, text="PKI-Backed Integrity Verification & Real-Time Monitoring",
                             font=("Segoe UI", 12))
        subtitle.pack(pady=(0, 20))

        author = tk.Label(frame, text=f"Developed by {config.AUTHOR}",
                           font=("Segoe UI", 11, "italic"))
        author.pack(pady=(0, 30))

        desc = (
            "This application provides end-to-end file integrity monitoring:\n\n"
            "  •  Issue per-user X.509 certificates and RSA key pairs\n"
            "  •  Register files into a digitally-signed integrity baseline\n"
            "  •  Continuously watch folders for unauthorized changes\n"
            "  •  Receive real-time alerts on integrity violations\n"
            "  •  Maintain a structured, tamper-evident audit trail\n"
            "  •  Export reports to CSV for compliance / review\n"
        )
        tk.Label(frame, text=desc, justify="left", font=("Segoe UI", 11)).pack(pady=10)

        quick = ttk.Frame(frame)
        quick.pack(pady=20)
        ttk.Button(quick, text="Go to PKI / Users", command=lambda: self.tabs.select(self.users_tab)).grid(row=0, column=0, padx=5)
        ttk.Button(quick, text="Go to Baseline", command=lambda: self.tabs.select(self.baseline_tab)).grid(row=0, column=1, padx=5)
        ttk.Button(quick, text="Go to Monitor", command=lambda: self.tabs.select(self.monitor_tab)).grid(row=0, column=2, padx=5)

    # =========================================================================
    # USERS / PKI TAB
    # =========================================================================
    def build_users_tab(self):
        frame = self.users_tab

        top = ttk.Frame(frame)
        top.pack(fill="x", padx=15, pady=15)

        ttk.Label(top, text="Username:").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        self.username_entry = ttk.Entry(top, width=30)
        self.username_entry.grid(row=0, column=1, padx=5, pady=5)

        ttk.Button(top, text="➕ Issue Certificate", command=self.generate_certificate).grid(row=0, column=2, padx=5)
        ttk.Button(top, text="🚫 Revoke Certificate", command=self.revoke_certificate).grid(row=0, column=3, padx=5)
        ttk.Button(top, text="🔄 Refresh", command=self.refresh_user_list).grid(row=0, column=4, padx=5)

        # Treeview of users
        columns = ("username", "status", "expires")
        self.user_tree = ttk.Treeview(frame, columns=columns, show="headings", height=15)
        self.user_tree.heading("username", text="Username")
        self.user_tree.heading("status", text="Certificate Status")
        self.user_tree.heading("expires", text="Expires")
        self.user_tree.column("username", width=250)
        self.user_tree.column("status", width=150, anchor="center")
        self.user_tree.column("expires", width=150, anchor="center")
        self.user_tree.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.user_tree.tag_configure("active", foreground="green")
        self.user_tree.tag_configure("revoked", foreground="red")

        self.refresh_user_list()

    def generate_certificate(self):
        username = self.username_entry.get().strip()
        if not username:
            messagebox.showwarning("Input Required", "Please enter a username.")
            return
        try:
            self.pki.register_user(username)
            self.logger.log_event(LEVEL_INFO, "USER_REGISTERED", username=username,
                                   message="New PKI certificate issued.")
            messagebox.showinfo("Success", f"Certificate successfully issued for '{username}'.")
            self.refresh_user_list()
            self.refresh_baseline_user_dropdown()
        except FileExistsError as e:
            messagebox.showerror("Error", str(e))
        except Exception as e:
            messagebox.showerror("Error", f"Could not issue certificate: {e}")

    def revoke_certificate(self):
        username = self.username_entry.get().strip()
        if not username:
            messagebox.showwarning("Input Required", "Please enter a username to revoke.")
            return
        if not self.pki.user_exists(username):
            messagebox.showerror("Error", f"No certificate found for '{username}'.")
            return
        if not messagebox.askyesno("Confirm Revocation",
                                    f"Are you sure you want to revoke the certificate for '{username}'?\n"
                                    "Files signed by this user will fail integrity checks afterwards."):
            return
        changed = self.pki.revoke_certificate(username)
        if changed:
            self.logger.log_event(LEVEL_WARNING, "USER_REVOKED", username=username,
                                   message="Certificate revoked by administrator.")
            messagebox.showinfo("Revoked", f"Certificate for '{username}' has been revoked.")
        else:
            messagebox.showinfo("Already Revoked", f"'{username}' was already revoked.")
        self.refresh_user_list()

    def refresh_user_list(self):
        for row in self.user_tree.get_children():
            self.user_tree.delete(row)
        for username, status, expires in self.pki.list_users():
            tag = "active" if status == "ACTIVE" else "revoked"
            self.user_tree.insert("", "end", values=(username, status, expires), tags=(tag,))

    # =========================================================================
    # BASELINE TAB
    # =========================================================================
    def build_baseline_tab(self):
        frame = self.baseline_tab

        top = ttk.Frame(frame)
        top.pack(fill="x", padx=15, pady=15)

        ttk.Label(top, text="Signing User:").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        self.baseline_user_var = tk.StringVar()
        self.baseline_user_combo = ttk.Combobox(top, textvariable=self.baseline_user_var,
                                                  state="readonly", width=27)
        self.baseline_user_combo.grid(row=0, column=1, padx=5, pady=5)

        ttk.Button(top, text="📄 Add File...", command=self.add_baseline_file).grid(row=0, column=2, padx=5)
        ttk.Button(top, text="📁 Add Folder...", command=self.add_baseline_folder).grid(row=0, column=3, padx=5)
        ttk.Button(top, text="✅ Re-Verify All", command=self.verify_all_baseline).grid(row=0, column=4, padx=5)
        ttk.Button(top, text="🗑️ Remove Selected", command=self.remove_baseline_file).grid(row=0, column=5, padx=5)

        columns = ("filepath", "username", "status", "last_checked")
        self.baseline_tree = ttk.Treeview(frame, columns=columns, show="headings", height=18)
        self.baseline_tree.heading("filepath", text="File Path")
        self.baseline_tree.heading("username", text="Registered By")
        self.baseline_tree.heading("status", text="Status")
        self.baseline_tree.heading("last_checked", text="Last Checked (UTC)")
        self.baseline_tree.column("filepath", width=420)
        self.baseline_tree.column("username", width=130, anchor="center")
        self.baseline_tree.column("status", width=110, anchor="center")
        self.baseline_tree.column("last_checked", width=180, anchor="center")
        self.baseline_tree.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.baseline_tree.tag_configure("OK", foreground="green")
        self.baseline_tree.tag_configure("TAMPERED", foreground="red")
        self.baseline_tree.tag_configure("MISSING", foreground="orange")

        self.refresh_baseline_user_dropdown()
        self.refresh_baseline_list()

    def refresh_baseline_user_dropdown(self):
        users = [u for u, status, _ in self.pki.list_users() if status == "ACTIVE"]
        self.baseline_user_combo["values"] = users
        if users and not self.baseline_user_var.get():
            self.baseline_user_var.set(users[0])

    def _register_single_file(self, username, filepath):
        try:
            file_hash, signature = self.signer.sign_file(username, filepath)
            self.db.add_file(username, filepath, file_hash, signature)
            self.logger.log_event(LEVEL_INFO, "FILE_BASELINED", filepath=filepath, username=username,
                                   message="File added to the signed integrity baseline.")
            return True
        except Exception as e:
            self.logger.log_event(LEVEL_WARNING, "BASELINE_ERROR", filepath=filepath, username=username,
                                   message=f"Failed to baseline file: {e}")
            return False

    def add_baseline_file(self):
        username = self.baseline_user_var.get()
        if not username:
            messagebox.showwarning("No User Selected", "Please issue/select a signing user first (PKI / Users tab).")
            return
        filepath = filedialog.askopenfilename(title="Select file to add to baseline")
        if not filepath:
            return
        if self._register_single_file(username, filepath):
            messagebox.showinfo("Baseline Updated", f"File registered:\n{filepath}")
            self.refresh_baseline_list()

    def add_baseline_folder(self):
        username = self.baseline_user_var.get()
        if not username:
            messagebox.showwarning("No User Selected", "Please issue/select a signing user first (PKI / Users tab).")
            return
        folder = filedialog.askdirectory(title="Select folder to baseline")
        if not folder:
            return

        count, failed = 0, 0
        for root_dir, _dirs, files in os.walk(folder):
            for fname in files:
                fpath = os.path.join(root_dir, fname)
                if self._register_single_file(username, fpath):
                    count += 1
                else:
                    failed += 1

        messagebox.showinfo("Baseline Updated", f"Registered {count} file(s).\nFailed: {failed}")
        self.refresh_baseline_list()

    def remove_baseline_file(self):
        selected = self.baseline_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Select a file in the table first.")
            return
        for item in selected:
            filepath = self.baseline_tree.item(item)["values"][0]
            self.db.remove_file(filepath)
            self.logger.log_event(LEVEL_INFO, "FILE_REMOVED_FROM_BASELINE", filepath=filepath,
                                   message="File removed from integrity baseline.")
        self.refresh_baseline_list()

    def verify_all_baseline(self):
        threading.Thread(target=self._verify_all_baseline_worker, daemon=True).start()

    def _verify_all_baseline_worker(self):
        self.status_var.set("Running full integrity verification...")
        records = self.db.all_filepaths()
        for filepath, username, _file_hash, signature in records:
            if not os.path.isfile(filepath):
                self.db.update_status(filepath, "MISSING")
                self.logger.log_event(LEVEL_ALERT, "FILE_MISSING", filepath=filepath, username=username,
                                       message="Monitored file is missing during scheduled scan.")
                continue
            valid = self.signer.verify_signature(username, filepath, signature)
            if valid:
                self.db.update_status(filepath, "OK")
            else:
                self.db.update_status(filepath, "TAMPERED")
                self.logger.log_event(LEVEL_ALERT, "INTEGRITY_VIOLATION", filepath=filepath, username=username,
                                       message="Scheduled scan detected a baseline mismatch.")
        self.status_var.set("Integrity verification complete.")
        self.root.after(0, self.refresh_baseline_list)

    def refresh_baseline_list(self):
        for row in self.baseline_tree.get_children():
            self.baseline_tree.delete(row)
        for filepath, username, _registered_at, status, last_checked in self.db.list_files():
            last_checked = (last_checked or "")[:19].replace("T", " ")
            self.baseline_tree.insert("", "end", values=(filepath, username, status, last_checked),
                                       tags=(status,))

    # =========================================================================
    # MONITOR TAB
    # =========================================================================
    def build_monitor_tab(self):
        frame = self.monitor_tab

        top = ttk.Frame(frame)
        top.pack(fill="x", padx=15, pady=15)

        ttk.Label(top, text="Folder to Monitor:").grid(row=0, column=0, padx=5, sticky="w")
        self.monitor_folder_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.monitor_folder_var, width=55).grid(row=0, column=1, padx=5)
        ttk.Button(top, text="Browse...", command=self.browse_monitor_folder).grid(row=0, column=2, padx=5)

        ttk.Label(top, text="Active User:").grid(row=1, column=0, padx=5, pady=5, sticky="w")
        self.monitor_user_var = tk.StringVar()
        self.monitor_user_combo = ttk.Combobox(top, textvariable=self.monitor_user_var,
                                                state="readonly", width=27)
        self.monitor_user_combo.grid(row=1, column=1, padx=5, pady=5, sticky="w")

        btn_frame = ttk.Frame(top)
        btn_frame.grid(row=1, column=2, padx=5, sticky="w")
        self.start_btn = ttk.Button(btn_frame, text="▶ Start Monitoring", command=self.start_monitoring)
        self.start_btn.pack(side="left", padx=3)
        self.stop_btn = ttk.Button(btn_frame, text="■ Stop Monitoring", command=self.stop_monitoring, state="disabled")
        self.stop_btn.pack(side="left", padx=3)

        self.monitor_state_var = tk.StringVar(value="⚪ Status: Idle")
        ttk.Label(frame, textvariable=self.monitor_state_var, font=("Segoe UI", 10, "bold")).pack(pady=(0, 5))

        self.monitor_output = scrolledtext.ScrolledText(frame, height=22, bg="#0d1117", fg="#c9d1d9",
                                                          font=("Consolas", 10))
        self.monitor_output.pack(fill="both", expand=True, padx=15, pady=(0, 15))
        self.monitor_output.tag_config("INFO", foreground="#58a6ff")
        self.monitor_output.tag_config("WARNING", foreground="#d29922")
        self.monitor_output.tag_config("ALERT", foreground="#f85149")

        self.refresh_monitor_user_dropdown()

    def refresh_monitor_user_dropdown(self):
        users = [u for u, status, _ in self.pki.list_users() if status == "ACTIVE"]
        self.monitor_user_combo["values"] = users
        if users and not self.monitor_user_var.get():
            self.monitor_user_var.set(users[0])

    def browse_monitor_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.monitor_folder_var.set(folder)

    def start_monitoring(self):
        folder = self.monitor_folder_var.get().strip()
        if not folder or not os.path.isdir(folder):
            messagebox.showwarning("Invalid Folder", "Please choose a valid folder to monitor.")
            return
        if self.monitoring_active:
            messagebox.showinfo("Already Running", "Monitoring is already active.")
            return

        username = self.monitor_user_var.get() or None

        handler = FIMEventHandler(self.db, self.signer, self.logger, active_user=username)
        self.observer = Observer()
        self.observer.schedule(handler, path=folder, recursive=True)
        self.observer.start()

        self.monitoring_active = True
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.monitor_state_var.set(f"🟢 Status: Monitoring '{folder}'")
        self._append_monitor_line("INFO", f"Real-time monitoring started on: {folder}")
        self.logger.log_event(LEVEL_INFO, "MONITOR_STARTED", filepath=folder, username=username or "",
                               message="Real-time folder monitoring started.")

    def stop_monitoring(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
            self.observer = None
        self.monitoring_active = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.monitor_state_var.set("⚪ Status: Idle")
        self._append_monitor_line("INFO", "Real-time monitoring stopped.")
        self.logger.log_event(LEVEL_INFO, "MONITOR_STOPPED", message="Real-time folder monitoring stopped.")

    def _append_monitor_line(self, level, text):
        timestamp = datetime.now().strftime("%H:%M:%S")
        icon = {"INFO": "ℹ️", "WARNING": "⚠️", "ALERT": "🚨"}.get(level, "•")
        self.monitor_output.insert(tk.END, f"[{timestamp}] {icon} {text}\n", level)
        self.monitor_output.see(tk.END)

    # =========================================================================
    # LOGS TAB
    # =========================================================================
    def build_logs_tab(self):
        frame = self.logs_tab

        top = ttk.Frame(frame)
        top.pack(fill="x", padx=15, pady=15)

        ttk.Button(top, text="🔄 Refresh Structured Log", command=self.refresh_structured_log).pack(side="left", padx=5)
        ttk.Button(top, text="🔐 View Encrypted Audit Log", command=self.view_encrypted_log).pack(side="left", padx=5)
        ttk.Button(top, text="💾 Export CSV Report", command=self.export_csv_report).pack(side="left", padx=5)

        columns = ("timestamp", "level", "event", "username", "filepath", "message")
        self.log_tree = ttk.Treeview(frame, columns=columns, show="headings", height=20)
        widths = {"timestamp": 160, "level": 70, "event": 170, "username": 90, "filepath": 250, "message": 300}
        headings = {"timestamp": "Timestamp (UTC)", "level": "Level", "event": "Event",
                     "username": "User", "filepath": "Path", "message": "Message"}
        for col in columns:
            self.log_tree.heading(col, text=headings[col])
            self.log_tree.column(col, width=widths[col], anchor="w")
        self.log_tree.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.log_tree.tag_configure("INFO", foreground="black")
        self.log_tree.tag_configure("WARNING", foreground="#b8860b")
        self.log_tree.tag_configure("ALERT", foreground="red")

        self.refresh_structured_log()

    def refresh_structured_log(self):
        for row in self.log_tree.get_children():
            self.log_tree.delete(row)
        for entry in reversed(self.logger.read_structured_log()):
            ts = entry.get("timestamp", "")[:19].replace("T", " ")
            self.log_tree.insert("", "end", values=(
                ts, entry.get("level", ""), entry.get("event", ""),
                entry.get("username", ""), entry.get("filepath", ""), entry.get("message", "")
            ), tags=(entry.get("level", "INFO"),))

    def view_encrypted_log(self):
        win = tk.Toplevel(self.root)
        win.title("Decrypted Audit Log (monitor.enc)")
        win.geometry("750x450")
        text = scrolledtext.ScrolledText(win, font=("Consolas", 9))
        text.pack(fill="both", expand=True, padx=10, pady=10)

        entries = self.logger.read_encrypted_log()
        if not entries:
            text.insert(tk.END, "No encrypted audit log entries found yet.\n")
        for line in entries:
            text.insert(tk.END, line + "\n")

    def export_csv_report(self):
        try:
            path = self.logger.export_csv()
            messagebox.showinfo("Export Complete", f"Report exported to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))

    # =========================================================================
    # DASHBOARD TAB
    # =========================================================================
    def build_dashboard_tab(self):
        frame = self.dashboard_tab

        top = ttk.Frame(frame)
        top.pack(fill="x", padx=15, pady=10)
        ttk.Button(top, text="🔄 Refresh Dashboard", command=self.refresh_dashboard).pack(side="left")

        self.dashboard_frame = ttk.Frame(frame)
        self.dashboard_frame.pack(fill="both", expand=True, padx=15, pady=10)

        self.refresh_dashboard()

    def refresh_dashboard(self):
        for widget in self.dashboard_frame.winfo_children():
            widget.destroy()

        entries = self.logger.read_structured_log(limit=5000)
        counts = {"INFO": 0, "WARNING": 0, "ALERT": 0}
        event_counts = {}
        for e in entries:
            counts[e.get("level", "INFO")] = counts.get(e.get("level", "INFO"), 0) + 1
            ev = e.get("event", "OTHER")
            event_counts[ev] = event_counts.get(ev, 0) + 1

        # Baseline status pie
        statuses = {"OK": 0, "TAMPERED": 0, "MISSING": 0}
        for _fp, _u, _r, status, _lc in self.db.list_files():
            statuses[status] = statuses.get(status, 0) + 1

        fig, axes = plt.subplots(1, 2, figsize=(9, 4))

        # Bar chart: log levels
        axes[0].bar(counts.keys(), counts.values(), color=["#58a6ff", "#d29922", "#f85149"])
        axes[0].set_title("Log Events by Severity")
        axes[0].set_ylabel("Count")

        # Pie chart: baseline status
        labels = [k for k, v in statuses.items() if v > 0] or ["No data"]
        values = [v for v in statuses.values() if v > 0] or [1]
        colors_map = {"OK": "#2ea043", "TAMPERED": "#f85149", "MISSING": "#d29922", "No data": "#888888"}
        pie_colors = [colors_map.get(l, "#888888") for l in labels]
        axes[1].pie(values, labels=labels, autopct="%1.0f%%", colors=pie_colors)
        axes[1].set_title("Baseline File Status")

        fig.tight_layout()
        canvas = FigureCanvasTkAgg(fig, master=self.dashboard_frame)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True)
        plt.close(fig)

    # =========================================================================
    # ABOUT TAB
    # =========================================================================
    def build_about_tab(self):
        frame = self.about_tab
        text = (
            f"{config.APP_NAME}\n"
            f"Version {config.APP_VERSION}\n\n"
            f"Developed by: {config.AUTHOR}\n\n"
            "A coursework project demonstrating practical application of:\n"
            "  • Public Key Infrastructure (RSA + X.509 self-signed certificates)\n"
            "  • Digital signatures for file integrity verification\n"
            "  • Real-time filesystem monitoring (watchdog)\n"
            "  • Structured + encrypted audit logging\n"
            "  • Data visualisation (matplotlib)\n"
            "  • Containerised deployment (Docker)\n\n"
            "Disclaimer: For coursework/demo purposes. Review the PKI key handling\n"
            "(private key passphrase, storage location) before any production use."
        )
        tk.Label(frame, text=text, justify="left", font=("Segoe UI", 11)).pack(padx=30, pady=30, anchor="w")

    # =========================================================================
    # Background tasks
    # =========================================================================
    def _start_periodic_scan(self):
        if self.scan_thread_running:
            return
        self.scan_thread_running = True

        def loop():
            while self.scan_thread_running:
                time.sleep(config.PERIODIC_SCAN_INTERVAL)
                try:
                    self._verify_all_baseline_worker()
                except Exception as e:
                    self.logger.log_event(LEVEL_WARNING, "SCAN_ERROR", message=str(e))

        threading.Thread(target=loop, daemon=True).start()

    def _poll_alerts(self):
        for entry in self.logger.get_pending_alerts():
            level = entry.get("level", "INFO")
            self._append_monitor_line(level, f"{entry.get('event')}: {entry.get('filepath')} - {entry.get('message')}")
            if level == LEVEL_ALERT:
                self.root.bell()
                messagebox.showwarning(
                    "🚨 Integrity Alert",
                    f"{entry.get('event')}\n\nFile: {entry.get('filepath')}\n"
                    f"User: {entry.get('username')}\n\n{entry.get('message')}"
                )
            self.refresh_baseline_list()
            self.refresh_structured_log()
        self.root.after(1000, self._poll_alerts)

    def _on_close(self):
        self.scan_thread_running = False
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=3)
        self.root.destroy()


# =============================================================================
if __name__ == "__main__":
    root = tk.Tk()
    app = FIMApp(root)
    root.mainloop()
