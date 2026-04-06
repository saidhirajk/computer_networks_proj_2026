import customtkinter as ctk
from app_colors import Colors

class DashboardPanel(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=Colors.BG_PANEL, corner_radius=10, **kwargs)
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(13, weight=1)
        
        # ---------------- TITLE ----------------
        self.title_lbl = ctk.CTkLabel(
            self, text="ANALYTICS & ALERTS",
            font=("Arial", 18, "bold"),
            text_color=Colors.CYAN
        )
        self.title_lbl.grid(row=0, column=0, pady=(15,20), padx=10, sticky="ew")
        
        # ---------------- STATUS ----------------
        self.health_lbl = self._create_metric(1, "Network Health:", "STABLE", Colors.GREEN)
        self.active_nodes_lbl = self._create_metric(2, "Active Nodes:", "12", Colors.CYAN)
        self.traffic_lvl_lbl = self._create_metric(3, "Traffic Level:", "NORMAL", Colors.GREEN)
        
        # Separator
        sep1 = ctk.CTkFrame(self, height=2, fg_color=Colors.CYAN_DIM)
        sep1.grid(row=4, column=0, sticky="ew", padx=15, pady=15)
        
        # ---------------- ML OUTPUT (NEW SECTION) ----------------
        self.event_lbl = self._create_metric(5, "Event Type:", "NORMAL", Colors.GREEN)
        self.risk_lbl = self._create_metric(6, "Risk Score:", "0", Colors.YELLOW)
        
        # Separator
        sep2 = ctk.CTkFrame(self, height=2, fg_color=Colors.CYAN_DIM)
        sep2.grid(row=7, column=0, sticky="ew", padx=15, pady=15)
        
        # ---------------- TRAFFIC METRICS ----------------
        self.sent_lbl = self._create_metric(8, "Packets Sent:", "0", Colors.TEXT_MAIN)
        self.delivered_lbl = self._create_metric(9, "Delivered:", "0", Colors.TEXT_MAIN)
        self.dropped_lbl = self._create_metric(10, "Dropped:", "0", Colors.YELLOW)
        self.attack_lbl = self._create_metric(11, "Attack Packets:", "0", Colors.RED)

        # Separator
        sep3 = ctk.CTkFrame(self, height=2, fg_color=Colors.CYAN_DIM)
        sep3.grid(row=12, column=0, sticky="ew", padx=15, pady=15)

        # ---------------- ALERTS ----------------
        alert_title = ctk.CTkLabel(
            self,
            text="SECURITY ALERTS",
            font=("Arial", 14, "bold"),
            text_color=Colors.YELLOW
        )
        alert_title.grid(row=13, column=0, pady=(0,5), padx=10, sticky="ew")
        
        self.alerts_box = ctk.CTkTextbox(
            self,
            fg_color=Colors.BG_MAIN,
            text_color=Colors.TEXT_MAIN,
            height=150,
            corner_radius=5
        )
        self.alerts_box.grid(row=14, column=0, padx=10, pady=5, sticky="nsew")
        self.alerts_box.insert("0.0", "[SYS] Monitoring initialized...\n")
        
    def _create_metric(self, row, title, val, color):
        frame = ctk.CTkFrame(self, fg_color="transparent")
        frame.grid(row=row, column=0, sticky="ew", padx=15, pady=5)
        frame.grid_columnconfigure(0, weight=1)
        
        title_l = ctk.CTkLabel(frame, text=title, font=("Arial", 14), text_color=Colors.TEXT_MAIN)
        title_l.grid(row=0, column=0, sticky="w")
        
        val_l = ctk.CTkLabel(frame, text=val, font=("Arial", 14, "bold"), text_color=color)
        val_l.grid(row=0, column=1, sticky="e")
        
        return val_l

    # ---------------- UPDATE ----------------
    def update_metrics(self, stats):

        self.sent_lbl.configure(text=str(stats.get("sent", 0)))
        self.delivered_lbl.configure(text=str(stats.get("delivered", 0)))
        self.dropped_lbl.configure(text=str(stats.get("dropped", 0)))
        self.attack_lbl.configure(text=str(stats.get("attack", 0)))

        # ML outputs
        event = stats.get("event", "normal")
        risk = stats.get("risk", 0)

        self.event_lbl.configure(
            text=event.upper(),
            text_color=Colors.RED if event == "intrusion" else Colors.GREEN
        )

        self.risk_lbl.configure(
            text=f"{int(risk)}%",
            text_color=Colors.RED if risk > 70 else Colors.YELLOW
        )

        # Health
        if stats.get("health") == "CRITICAL":
            self.health_lbl.configure(text="CRITICAL", text_color=Colors.RED)
        elif stats.get("health") == "WARNING":
            self.health_lbl.configure(text="WARNING", text_color=Colors.YELLOW)
        else:
            self.health_lbl.configure(text="STABLE", text_color=Colors.GREEN)

        # Traffic
        self.traffic_lvl_lbl.configure(
            text=stats.get("traffic", "NORMAL"),
            text_color=Colors.RED if stats.get("traffic") == "HIGH" else Colors.GREEN
        )

    # ---------------- ALERTS ----------------
    def add_alert(self, msg):
        self.alerts_box.insert("1.0", f"> {msg}\n")

        # Limit size (VERY IMPORTANT)
        if float(self.alerts_box.index('end-1c').split('.')[0]) > 50:
            self.alerts_box.delete("40.0", "end")