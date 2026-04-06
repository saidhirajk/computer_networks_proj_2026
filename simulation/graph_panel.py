import customtkinter as ctk
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from app_colors import Colors
from collections import deque
import numpy as np

class LiveGraphPanel(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=Colors.BG_PANEL, corner_radius=10, **kwargs)
        
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)
        
        # Title
        self.title_lbl = ctk.CTkLabel(self, text="LIVE TRAFFIC RATES", font=("Arial", 16, "bold"), text_color=Colors.CYAN)
        self.title_lbl.grid(row=0, column=0, pady=(10,0), padx=10, sticky="w")
        
        # Matplotlib Setup
        self.fig, self.ax = plt.subplots(figsize=(6, 4), dpi=90, facecolor=Colors.BG_PANEL)
        self.ax.set_facecolor(Colors.BG_MAIN)
        self.ax.tick_params(axis='x', colors=Colors.TEXT_MAIN)
        self.ax.tick_params(axis='y', colors=Colors.TEXT_MAIN)
        for spine in self.ax.spines.values():
            spine.set_color(Colors.CYAN_DIM)
            
        self.canvas_widget = FigureCanvasTkAgg(self.fig, master=self)
        self.canvas_widget.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        
        # Data History
        self.max_pts = 30
        self.history_sent = deque([0]*self.max_pts, maxlen=self.max_pts)
        self.history_dropped = deque([0]*self.max_pts, maxlen=self.max_pts)
        self.history_attack = deque([0]*self.max_pts, maxlen=self.max_pts)
        
        # Lines
        self.line_sent, = self.ax.plot([], [], color=Colors.GREEN, label="Normal", linewidth=2)
        self.line_drop, = self.ax.plot([], [], color=Colors.YELLOW, label="Dropped", linewidth=2)
        self.line_atk, = self.ax.plot([], [], color=Colors.RED, label="Attack", linewidth=2)
        
        self.ax.legend(loc='upper left', facecolor=Colors.BG_PANEL, edgecolor=Colors.CYAN_DIM, labelcolor=Colors.TEXT_MAIN)
        self.ax.set_xlim(0, self.max_pts - 1)
        self.ax.set_ylim(0, 5) 
        
    def update_graph(self, rates):
        self.history_sent.append(rates.get("sent", 0))
        self.history_dropped.append(rates.get("dropped", 0))
        self.history_attack.append(rates.get("attack", 0))
        
        x_data = list(range(len(self.history_sent)))
        self.line_sent.set_data(x_data, list(self.history_sent))
        self.line_drop.set_data(x_data, list(self.history_dropped))
        self.line_atk.set_data(x_data, list(self.history_attack))
        
        max_val = max(max(self.history_sent), max(self.history_dropped), max(self.history_attack), 5)
        self.ax.set_ylim(-1, max_val + (max_val*0.2))
        
        self.canvas_widget.draw()

class DistributionBarChart(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=Colors.BG_PANEL, corner_radius=10, **kwargs)
        
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)
        
        self.title_lbl = ctk.CTkLabel(self, text="TOTAL NETWORK LOAD", font=("Arial", 16, "bold"), text_color=Colors.CYAN)
        self.title_lbl.grid(row=0, column=0, pady=(10,0), padx=10, sticky="w")
        
        self.fig, self.ax = plt.subplots(figsize=(6, 4), dpi=90, facecolor=Colors.BG_PANEL)
        self.ax.set_facecolor(Colors.BG_MAIN)
        self.ax.tick_params(axis='x', colors=Colors.TEXT_MAIN)
        self.ax.tick_params(axis='y', colors=Colors.TEXT_MAIN)
        for spine in self.ax.spines.values():
            spine.set_color(Colors.CYAN_DIM)
            
        self.categories = ['Sent', 'Delivered', 'Dropped', 'Attack']
        self.colors = [Colors.TEXT_MAIN, Colors.GREEN, Colors.YELLOW, Colors.RED]
        self.bars = self.ax.bar(self.categories, [0,0,0,0], color=self.colors)
        self.ax.set_ylim(0, 100)
        
        self.canvas_widget = FigureCanvasTkAgg(self.fig, master=self)
        self.canvas_widget.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=10, pady=10)

    def update_graph(self, stats):
        data = [stats.get("sent",0), stats.get("delivered",0), stats.get("dropped",0), stats.get("attack",0)]
        for bar, h in zip(self.bars, data):
            bar.set_height(h)
            
        max_val = max(data) if data else 100
        self.ax.set_ylim(0, max((max_val + max_val*0.2), 100))
        self.canvas_widget.draw()

class LegendPanel(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=Colors.BG_PANEL, corner_radius=10, **kwargs)
        
        self.grid_columnconfigure(0, weight=1)
        
        title_lbl = ctk.CTkLabel(self, text="SIMULATION CONTROLS LEGEND", font=("Arial", 16, "bold"), text_color=Colors.CYAN)
        title_lbl.grid(row=0, column=0, pady=(15,10), padx=15, sticky="w")
        
        help_text = (
            "• Pause Simulation: Halts all packet animations instantly.\n\n"
            "• Link Failure (Yellow): Snaps a random connection forcing "
            "OSPF protocol to reroute data around the broken path.\n\n"
            "• Node Failure (Orange): Completely disables a random Router/"
            "Switch causing massive topology shifts.\n\n"
            "• Toggle Attack (Red): Spawns severe DDoS floods of malicious "
            "packets originating from Edge devices.\n\n"
            "• Enable Firewall: Hardware-level filtering that blocks "
            "malicious traffic before it enters deep into the network."
        )
        
        desc_lbl = ctk.CTkLabel(self, text=help_text, font=("Arial", 14), text_color=Colors.TEXT_MAIN, justify="left", wraplength=500)
        desc_lbl.grid(row=1, column=0, pady=(0,15), padx=20, sticky="w")
