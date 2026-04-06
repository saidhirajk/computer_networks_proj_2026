import customtkinter as ctk
import math
from app_colors import Colors

class NetworkCanvas(ctk.CTkCanvas):
    def __init__(self, master, network_sim, **kwargs):
        super().__init__(master, **kwargs)
        self.sim = network_sim
        self.configure(bg=Colors.BG_MAIN, highlightthickness=0)
        self.packets = []
        self.node_radius = 15
        self.bind("<Configure>", self._on_resize)
        
    def _on_resize(self, event):
        self.draw_graph()
        
    def draw_graph(self):
        self.delete("all")
        
        # Drawing a subtle grid background
        for i in range(0, 1200, 50):
            self.create_line(i, 0, i, 800, fill="#121820", dash=(2, 4))
            self.create_line(0, i, 1200, i, fill="#121820", dash=(2, 4))
            
        # Draw Architectural Subnet Zones
        # Client Edge
        self.create_rectangle(50, 100, 180, 600, fill="#161c24", outline="#253240", width=2, dash=(4,4), tags="zone")
        self.create_text(115, 620, text="CLIENT EDGE", fill="#4f6176", font=("Arial", 10, "bold"), tags="zone")
        # Internal Core
        self.create_rectangle(240, 120, 760, 580, fill="#0f141a", outline="#253240", width=2, dash=(4,4), tags="zone")
        self.create_text(500, 600, text="CORE ROUTING BACKBONE", fill="#4f6176", font=("Arial", 10, "bold"), tags="zone")
        # Server Farm
        self.create_rectangle(830, 150, 970, 550, fill="#161c24", outline="#253240", width=2, dash=(4,4), tags="zone")
        self.create_text(900, 570, text="SECURE DATA CENTER", fill="#4f6176", font=("Arial", 10, "bold"), tags="zone")
        
        # Draw edges
        for u, v, d in self.sim.graph.edges(data=True):
            status = d.get("status", "up")
            xu, yu = self.sim.nodes_data[u]["x"], self.sim.nodes_data[u]["y"]
            xv, yv = self.sim.nodes_data[v]["x"], self.sim.nodes_data[v]["y"]
            
            color = Colors.CYAN_DIM if status == "up" else Colors.RED
            dash = () if status == "up" else (4, 4)
            width = 2
            
            self.create_line(xu, yu, xv, yv, fill=color, width=width, dash=dash, tags="edge")
            
            if status == "down":
                mx, my = (xu+xv)/2, (yu+yv)/2
                self.create_text(mx, my, text="X", fill=Colors.RED, font=("Arial", 16, "bold"), tags="edge")

        # Draw nodes
        for node, data in self.sim.nodes_data.items():
            x, y = data["x"], data["y"]
            
            is_down = getattr(self.sim, "down_nodes", None) and node in self.sim.down_nodes
            node_outline = Colors.RED if is_down else Colors.CYAN
            node_glow = Colors.RED if is_down else Colors.CYAN_DIM
            
            # Glow effect
            self.create_oval(x-self.node_radius-5, y-self.node_radius-5, x+self.node_radius+5, y+self.node_radius+5,
                             outline=node_glow, width=2, tags="node_glow")
            self.create_oval(x-self.node_radius, y-self.node_radius, x+self.node_radius, y+self.node_radius,
                             fill=Colors.BG_PANEL, outline=node_outline, width=3, tags="node")
            
            if is_down:
                self.create_text(x, y, text="X", fill=Colors.RED, font=("Arial", 16, "bold"), tags="node")
            
            # Node label
            self.create_text(x, y + self.node_radius + 15, text=node, fill=Colors.TEXT_MAIN, font=("Arial", 10), tags="node_label")

    def spawn_packet(self, src, dst, is_malicious=False):
        route = self.sim.get_route(src, dst)
        if not route or len(route) < 2: return
        
        color = Colors.RED if is_malicious else Colors.GREEN
        self.packets.append({
            "route": route,
            "current_idx": 0,
            "progress": 0.0,
            "color": color,
            "is_malicious": is_malicious
        })

    def update_animation(self, speed_factor=1.0, firewall_on=False, callbacks=None):
        new_packets = []
        self.delete("packet")
        
        for p in self.packets:
            idx = p["current_idx"]
            route = p["route"]
            
            if firewall_on and p["is_malicious"]:
                current_node = route[idx]
                if "Core" in current_node or "Dist" in current_node:
                    if callbacks and "dropped" in callbacks:
                         callbacks["dropped"]()
                    continue
            
            if idx >= len(route) - 1:
                if callbacks and "delivered" in callbacks:
                     callbacks["delivered"](p["is_malicious"])
                continue
                
            u = route[idx]
            v = route[idx+1]
            
            if self.sim.graph.has_edge(u, v) and self.sim.graph[u][v].get("status") == "down":
                new_route = self.sim.get_route(u, route[-1])
                if new_route:
                    p["route"] = new_route
                    p["current_idx"] = 0
                    p["progress"] = 0.0
                    new_packets.append(p)
                else:
                    if callbacks and "dropped" in callbacks:
                         callbacks["dropped"]()
                continue
                
            xu, yu = self.sim.nodes_data[u]["x"], self.sim.nodes_data[u]["y"]
            xv, yv = self.sim.nodes_data[v]["x"], self.sim.nodes_data[v]["y"]
            
            p["progress"] += 0.02 * speed_factor
            
            if p["progress"] >= 1.0:
                p["current_idx"] += 1
                p["progress"] = 0.0
                new_packets.append(p)
                prx, pry = xv, yv
            else:
                new_packets.append(p)
                prx = xu + (xv - xu) * p["progress"]
                pry = yu + (yv - yu) * p["progress"]
            
            r = 4
            self.create_oval(prx-r-2, pry-r-2, prx+r+2, pry+r+2, fill="", outline=p["color"], tags="packet")
            self.create_oval(prx-r, pry-r, prx+r, pry+r, fill=p["color"], outline="", tags="packet")
            
        self.packets = new_packets
