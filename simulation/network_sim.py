import networkx as nx
import random

class NetworkSimulation:
    def __init__(self):
        self.graph = nx.Graph()
        self.nodes_data = {}
        self.routes = {}
        self.down_nodes = set()
        self._build_topology()
        self.calculate_routes()
        
    def _build_topology(self):
        # Core routers
        self.add_node("Core-1", 500, 250, "router")
        self.add_node("Core-2", 500, 450, "router")
        
        # Distribution switches
        self.add_node("Dist-A", 300, 200, "switch")
        self.add_node("Dist-B", 300, 500, "switch")
        self.add_node("Dist-C", 700, 200, "switch")
        self.add_node("Dist-D", 700, 500, "switch")
        
        # Access / PCs
        self.add_node("PC-1", 100, 150, "pc")
        self.add_node("PC-2", 100, 250, "pc")
        self.add_node("PC-3", 100, 450, "pc")
        self.add_node("PC-4", 100, 550, "pc")
        
        self.add_node("Serv-1", 900, 200, "server")
        self.add_node("Serv-DB", 900, 350, "server")
        self.add_node("Serv-2", 900, 500, "server")
        
        # Core links
        self.add_link("Core-1", "Core-2", 2)
        
        self.add_link("Core-1", "Dist-A", 1)
        self.add_link("Core-2", "Dist-A", 5) # Backup higher cost
        self.add_link("Core-1", "Dist-B", 5) # Backup
        self.add_link("Core-2", "Dist-B", 1)
        
        self.add_link("Core-1", "Dist-C", 1)
        self.add_link("Core-2", "Dist-D", 1)
        self.add_link("Dist-C", "Dist-D", 2)
        self.add_link("Dist-A", "Dist-B", 2)
        
        # Edge links (PCs to Switches)
        self.add_link("Dist-A", "PC-1", 1)
        self.add_link("Dist-A", "PC-2", 1)
        self.add_link("Dist-B", "PC-3", 1)
        self.add_link("Dist-B", "PC-4", 1)
        
        # Edge links (Servers)
        self.add_link("Dist-C", "Serv-1", 1)
        self.add_link("Dist-C", "Serv-DB", 1)
        self.add_link("Dist-D", "Serv-DB", 5) # backup
        self.add_link("Dist-D", "Serv-2", 1)

        # ---------------- DEPARTMENT MAPPING ----------------
        self.node_department = {
            # HR Users
            "PC-1": "HR",
            "PC-2": "HR",

            # Guest Users
            "PC-3": "Guest",
            "PC-4": "Guest",

            # Admin / Secure Systems
            "Serv-1": "Admin",
            "Serv-2": "Admin",
            "Serv-DB": "Admin",

            # Core network (optional label)
            "Core-1": "Core",
            "Core-2": "Core",
            "Dist-A": "Core",
            "Dist-B": "Core",
            "Dist-C": "Core",
            "Dist-D": "Core"
        }

    def add_node(self, id_str, x, y, n_type):
        self.graph.add_node(id_str, pos=(x,y), type=n_type)
        self.nodes_data[id_str] = {"x": x, "y": y, "type": n_type}

    def add_link(self, u, v, weight=1):
        self.graph.add_edge(u, v, weight=weight, status="up")

    def calculate_routes(self):
        # Precalculate all shortest paths
        self.routes.clear()
        
        # Build active subgraph
        G_up = nx.Graph()
        for u, v, d in self.graph.edges(data=True):
            if d.get("status", "up") == "up":
                G_up.add_edge(u, v, weight=d.get("weight", 1))
                
        for u in self.graph.nodes:
            self.routes[u] = {}
            for v in self.graph.nodes:
                if u != v:
                    try:
                        self.routes[u][v] = nx.shortest_path(G_up, source=u, target=v, weight='weight')
                    except Exception:
                        self.routes[u][v] = None
                        
    def fail_random_link(self):
        # Look for core/dist links that are currently UP
        valid_links = []
        for u, v, d in self.graph.edges(data=True):
            if d.get("status", "up") == "up":
                if ("Core" in u or "Dist" in u) and ("Core" in v or "Dist" in v):
                    valid_links.append((u, v))
                    
        if not valid_links:
            # Fallback to any link
            for u, v, d in self.graph.edges(data=True):
                 if d.get("status", "up") == "up":
                     valid_links.append((u,v))
                     
        if not valid_links:
            return None
            
        u, v = random.choice(valid_links)
        self.graph[u][v]["status"] = "down"
        self.calculate_routes()
        return (u, v)

    def restore_all_links(self):
        self.down_nodes.clear()
        for u, v, d in self.graph.edges(data=True):
            d["status"] = "up"
        self.calculate_routes()

    def fail_random_node(self):
        active_nodes = [n for n in self.nodes_data if n not in self.down_nodes and "PC" not in n]
        if not active_nodes: return None
        node = random.choice(active_nodes)
        self.down_nodes.add(node)
        
        for u, v in self.graph.edges(node):
            self.graph[u][v]["status"] = "down"
            
        self.calculate_routes()
        return node
        
    def restore_node(self, node):
        if node in self.down_nodes:
            self.down_nodes.remove(node)
            for u, v in self.graph.edges(node):
                other = v if u == node else u
                if other not in self.down_nodes:
                    self.graph[u][v]["status"] = "up"
            self.calculate_routes()
            
    def restore_link(self, u, v):
        if self.graph.has_edge(u, v):
            if u not in self.down_nodes and v not in self.down_nodes:
                self.graph[u][v]["status"] = "up"
                self.calculate_routes()

    def get_route(self, src, dst):
        return self.routes.get(src, {}).get(dst)
