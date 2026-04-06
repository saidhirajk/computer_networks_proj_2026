import customtkinter as ctk
import random
import time
from network_sim import NetworkSimulation
from dashboard_panel import DashboardPanel
from controls import ControlsPanel
from canvas_view import NetworkCanvas
from graph_panel import LiveGraphPanel, LegendPanel, DistributionBarChart
from app_colors import Colors
from ml_engine import MLEngine


ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

class CyberSecNetworkApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("AI-Driven Self-Healing Enterprise Network")
        self.geometry("1600x900")
        self.configure(fg_color=Colors.BG_MAIN)
        
        # Core layout (Sidebar + Container)
        self.grid_columnconfigure(0, weight=0) # Sidebar
        self.grid_columnconfigure(1, weight=1) # Container content
        self.grid_rowconfigure(0, weight=1)    # Full height
        
        # Init simulation
        self.sim = NetworkSimulation()
        
        # State variables
        self.is_running = True
        self.is_attack_mode = False
        self.is_firewall_on = False
        self.speed = 1.0
        
        # Stats
        self.stats = {
                "sent": 0,
                "delivered": 0,
                "dropped": 0,
                "attack": 0,
                "health": "STABLE",
                "traffic": "NORMAL",
                "event": "normal",     
                "risk": 0              
            }
        
        self.last_stats = self.stats.copy()
        self.down_events = []
        
        self._build_sidebar()
        self._build_sim_frame()
        self._build_analytics_frame()
        
        # Callbacks for canvas
        self.canvas_callbacks = {
            "delivered": self.on_packet_delivered,
            "dropped": self.on_packet_dropped
        }
        
        self.ml = MLEngine()
        # Start loops
        self.update_loop()
        self.traffic_generator_loop()
        self.restoration_loop()
        self.sampling_loop()
        
        # Default starting view
        self.select_frame("sim")
        

    def _build_sidebar(self):
        self.sidebar_frame = ctk.CTkFrame(self, width=200, corner_radius=0, fg_color=Colors.BG_PANEL)
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")
        self.sidebar_frame.grid_rowconfigure(4, weight=1)
        
        logo_label = ctk.CTkLabel(self.sidebar_frame, text="NOC MANAGER", font=("Arial", 20, "bold"), text_color=Colors.CYAN)
        logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))
        
        self.sim_btn = ctk.CTkButton(self.sidebar_frame, text="Network Simulation", command=lambda: self.select_frame("sim"), fg_color="transparent", text_color=Colors.TEXT_MAIN, hover_color=Colors.BG_MAIN)
        self.sim_btn.grid(row=1, column=0, padx=20, pady=10)
        
        self.analytics_btn = ctk.CTkButton(self.sidebar_frame, text="Advanced Analytics", command=lambda: self.select_frame("analytics"), fg_color="transparent", text_color=Colors.TEXT_MAIN, hover_color=Colors.BG_MAIN)
        self.analytics_btn.grid(row=2, column=0, padx=20, pady=10)

    def _build_sim_frame(self):
        self.sim_frame = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        
        self.sim_frame.grid_columnconfigure(0, weight=3) # Canvas
        self.sim_frame.grid_columnconfigure(1, weight=1) # Dashboard
        self.sim_frame.grid_rowconfigure(0, weight=4)    # Top area
        self.sim_frame.grid_rowconfigure(1, weight=0)    # Controls
        
        self.canvas = NetworkCanvas(self.sim_frame, self.sim, width=1000, height=700)
        self.canvas.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        
        self.dashboard = DashboardPanel(self.sim_frame)
        self.dashboard.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
        
        hooks = {
            "toggle_sim": self.toggle_sim,
            "fail_link": self.simulate_link_failure,
            "fail_node": self.simulate_node_failure,
            "toggle_attack": self.toggle_attack,
            "toggle_firewall": self.toggle_firewall,
            "change_speed": self.change_speed
        }
        
        self.controls = ControlsPanel(self.sim_frame, hooks)
        self.controls.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=(0,10))

    def _build_analytics_frame(self):
        self.analytics_frame = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        
        self.analytics_frame.grid_columnconfigure(0, weight=1)
        self.analytics_frame.grid_columnconfigure(1, weight=1)
        self.analytics_frame.grid_rowconfigure(0, weight=1)
        self.analytics_frame.grid_rowconfigure(1, weight=1)
        
        title = ctk.CTkLabel(self.analytics_frame, text="Advanced Metrics & Documentation", font=("Arial", 24, "bold"), text_color=Colors.TEXT_HILITE)
        title.grid(row=0, column=0, columnspan=2, pady=(20,0), sticky="n")
        
        # Real-time line graph
        self.graph_panel = LiveGraphPanel(self.analytics_frame)
        self.graph_panel.grid(row=1, column=0, sticky="nsew", padx=20, pady=20)
        
        # Distribution bar chart
        self.bar_chart = DistributionBarChart(self.analytics_frame)
        self.bar_chart.grid(row=1, column=1, sticky="nsew", padx=20, pady=20)
        
        # Legend (putting it at bottom spanning cols)
        self.legend_panel = LegendPanel(self.analytics_frame)
        self.legend_panel.grid(row=2, column=0, columnspan=2, sticky="new", padx=20, pady=(0,20))

    def select_frame(self, name):
        # Update button colors
        if name == "sim":
            self.sim_btn.configure(fg_color=Colors.BG_MAIN, text_color=Colors.CYAN)
            self.analytics_btn.configure(fg_color="transparent", text_color=Colors.TEXT_MAIN)
            self.analytics_frame.grid_forget()
            self.sim_frame.grid(row=0, column=1, sticky="nsew")
        else:
            self.analytics_btn.configure(fg_color=Colors.BG_MAIN, text_color=Colors.CYAN)
            self.sim_btn.configure(fg_color="transparent", text_color=Colors.TEXT_MAIN)
            self.sim_frame.grid_forget()
            self.analytics_frame.grid(row=0, column=1, sticky="nsew")

    def log_alert(self, msg):
        self.dashboard.add_alert(msg)
        
    def toggle_sim(self):
        self.is_running = not self.is_running
        if self.is_running:
            self.controls.update_btn_state("sim", "Pause Simulation", Colors.CYAN_DIM, Colors.BG_MAIN)
            self.log_alert("Simulation resumed.")
        else:
            self.controls.update_btn_state("sim", "Resume Simulation", Colors.GREEN, Colors.BG_MAIN)
            self.log_alert("Simulation paused.")
            
    def simulate_link_failure(self):
        failed_link = self.sim.fail_random_link()
        if failed_link:
            u, v = failed_link
            self.log_alert(f"CRITICAL: Link {u} <-> {v} FAILED! OSPF Recalculating...")
            self.stats["health"] = "WARNING"
            self.dashboard.update_metrics(self.stats)
            self.canvas.draw_graph()
            
            # Auto restore in 15 seconds
            restore_time = time.time() + 15
            self.down_events.append({"type": "link", "id": (u, v), "restore_time": restore_time})

    def simulate_node_failure(self):
        failed_node = self.sim.fail_random_node()
        if failed_node:
            self.log_alert(f"CRITICAL: Node {failed_node} OFFLINE! OSPF Recalculating...")
            self.stats["health"] = "CRITICAL"
            self.dashboard.update_metrics(self.stats)
            self.canvas.draw_graph()
            
            # Auto restore in 20 seconds
            restore_time = time.time() + 20
            self.down_events.append({"type": "node", "id": failed_node, "restore_time": restore_time})

    def toggle_attack(self):
        self.is_attack_mode = not self.is_attack_mode
        if self.is_attack_mode:
            self.controls.update_btn_state("attack", "Stop Attack", "#CC0033", Colors.TEXT_HILITE)
            self.log_alert("WARNING: DDoS Attack INITIATED!")
            self.stats["traffic"] = "HIGH"
        else:
            self.controls.update_btn_state("attack", "Toggle Attack Mode", Colors.RED, Colors.TEXT_HILITE)
            self.log_alert("INFO: DDoS Attack STOPPED.")
            self.stats["traffic"] = "NORMAL"
        self.dashboard.update_metrics(self.stats)
            
    def toggle_firewall(self):
        self.is_firewall_on = not self.is_firewall_on
        if self.is_firewall_on:
            self.controls.update_btn_state("fw", "Disable Firewall", Colors.CYAN_DIM, Colors.BG_MAIN)
            self.log_alert("SYS: Hardware Firewall ENABLED.")
        else:
            self.controls.update_btn_state("fw", "Enable Firewall", Colors.BG_MAIN, Colors.CYAN, Colors.CYAN)
            self.log_alert("SYS: Hardware Firewall DISABLED.")
            
    def change_speed(self, val):
        self.speed = float(val)

    def on_packet_delivered(self, is_malicious):
        if is_malicious:
            self.stats["attack"] += 1
            if self.stats["attack"] % 10 == 0:
                self.log_alert("WARNING: Malicious packet bypassed security!")
        else:
            self.stats["delivered"] += 1

    def on_packet_dropped(self):
        self.stats["dropped"] += 1

    def traffic_generator_loop(self):
        if self.is_running:
            # Generate normal traffic
            if random.random() < 0.6:
                pcs = [n for n, d in self.sim.nodes_data.items() if d["type"] == "pc" and n not in self.sim.down_nodes]
                servers = [n for n, d in self.sim.nodes_data.items() if d["type"] == "server" and n not in self.sim.down_nodes]
                if pcs and servers:
                    src = random.choice(pcs)
                    dst = random.choice(servers)
                    self.canvas.spawn_packet(src, dst, is_malicious=False)
                    self.stats["sent"] += 1
            
            # Generate malicious traffic
            if self.is_attack_mode:
                for _ in range(4): # rapid bursts
                    pcs = [n for n, d in self.sim.nodes_data.items() if d["type"] == "pc" and n not in self.sim.down_nodes]
                    servers = [n for n, d in self.sim.nodes_data.items() if d["type"] == "server" and n not in self.sim.down_nodes]
                    if pcs and servers:
                        src = random.choice(pcs)
                        dst = random.choice(servers)
                        self.canvas.spawn_packet(src, dst, is_malicious=True)
                        self.stats["sent"] += 1
                        
        self.after(int(500 / self.speed), self.traffic_generator_loop)
        
    def restoration_loop(self):
        current_time = time.time()
        restored_anything = False
        active_events = []
        for event in self.down_events:
            if current_time >= event["restore_time"]:
                if event["type"] == "link":
                    u, v = event["id"]
                    self.sim.restore_link(u, v)
                    self.log_alert(f"SYS: Link {u} <-> {v} RESTORED. Path restabilized.")
                elif event["type"] == "node":
                    node = event["id"]
                    self.sim.restore_node(node)
                    self.log_alert(f"SYS: Node {node} RESTORED. Path restabilized.")
                restored_anything = True
            else:
                active_events.append(event)
                
        self.down_events = active_events
        
        if restored_anything:
            if not self.down_events:
                 self.stats["health"] = "STABLE"
            self.dashboard.update_metrics(self.stats)
            self.canvas.draw_graph()
            
        self.after(1000, self.restoration_loop)

    def sampling_loop(self):
        rates = {
            "sent": self.stats["sent"] - self.last_stats["sent"],
            "dropped": self.stats["dropped"] - self.last_stats["dropped"],
            "attack": self.stats["attack"] - self.last_stats["attack"]
        }
        self.last_stats = self.stats.copy()
        
        try:
            self.graph_panel.update_graph(rates)
            self.bar_chart.update_graph(self.stats)
        except Exception:
            pass # catch any rendering delays
        self.after(1000, self.sampling_loop)

    def update_loop(self):
        if self.is_running:
            features = self.generate_features()
            event, risk = self.ml.predict(features)

            self.stats["event"] = event
            self.stats["risk"] = risk
            self.canvas.update_animation(speed_factor=self.speed, firewall_on=self.is_firewall_on, callbacks=self.canvas_callbacks)
            self.dashboard.update_metrics(self.stats)
            
        self.after(30, self.update_loop)

    def generate_features(self):
         # Select node → get department
            node = random.choice(list(self.sim.nodes_data.keys()))
            dept = self.sim.node_department.get(node, "Core")

            # Base metrics from simulation
            sent = self.stats.get("sent", 0)
            dropped = self.stats.get("dropped", 0)

            # ---------------- REALISTIC FEATURES ----------------

            # Bandwidth (based on traffic load)
            bandwidth = min(100, (sent % 100) + random.uniform(5, 25))

            # Latency increases with load
            latency = random.uniform(10, 40) + (bandwidth * 0.5)

            # Request rate normalized (not exploding)
            request_rate = (sent % 200) + random.uniform(10, 50)

            # Error rate proportional to drops
            error_rate = min(20, (dropped % 20) + random.uniform(0, 5))

            return {
                "bandwidth_usage": bandwidth,
                "latency": latency,
                "request_rate": request_rate,
                "error_rate": error_rate,
                "department": dept
            }

if __name__ == "__main__":
    app = CyberSecNetworkApp()
    # draw initial state
    app.canvas.draw_graph()
    app.mainloop()
