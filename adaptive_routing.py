import heapq
from collections import defaultdict
from scapy.all import rdpcap, TCP, IP
import networkx as nx
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import time

# -----------------------------
# COLOR SCHEME
# -----------------------------
BG_COLOR = "#1e1e2f"          # dark background
FG_COLOR = "#ffffff"           # text color
NODE_COLOR = "#1E90FF"        # all nodes blue
PATH_NODE_COLOR = "#FFD700"    # optimal path nodes yellow
EDGE_COLOR = "#111111"         # all edges dark black
PATH_EDGE_COLOR = "#006400"    # optimal path edges dark green

# -----------------------------
# GRAPH TOPOLOGY
# -----------------------------
graph = {
    'R1': {'R3': None, 'R4': None, 'R2': None},
    'R2': {'R5': None, 'R1': None, 'R6': None},
    'R3': {'R1': None, 'R5': None, 'R6': None},
    'R4': {'R6': None, 'R1': None, 'R5': None},
    'R5': {'R2': None, 'R4': None, 'R3': None},
    'R6': {'R2': None, 'R4': None, 'R3': None}
}

edges = [
    ('R1','R3'), ('R1','R4'), ('R1','R2'),
    ('R2','R5'), ('R2','R6'),
    ('R3','R5'), ('R3','R6'),
    ('R4','R5'), ('R4','R6')
]

# -----------------------------
# COST FUNCTION & DIJKSTRA
# -----------------------------
def compute_cost(delay, bandwidth, load, alpha=0.5, beta=0.3, gamma=0.2):
    delay = float(delay)
    bandwidth = float(bandwidth)
    load = float(load)
    if bandwidth <= 0: bandwidth = 0.001
    return alpha*delay + beta*(1/bandwidth) + gamma*load

def adaptive_dijkstra(graph, source, destination):
    pq = [(0, source, [])]
    visited = set()
    while pq:
        cost, node, path = heapq.heappop(pq)
        if node in visited: continue
        visited.add(node)
        path = path + [node]
        if node == destination: return path, cost
        for neighbor, metrics in graph[node].items():
            if metrics is None: continue
            d,bw,l = metrics
            edge_cost = compute_cost(d,bw,l)
            heapq.heappush(pq,(cost+edge_cost, neighbor, path))
    return None, float('inf')

# -----------------------------
# PCAP METRICS EXTRACTION
# -----------------------------
def extract_edge_metrics_from_pcap(pcap_file, edges):
    packets = rdpcap(pcap_file)
    edge_metrics = {}
    edge_count = len(edges)
    pkt_per_edge = max(len(packets)//edge_count,1)
    
    for idx, (u,v) in enumerate(edges):
        pkts = packets[idx*pkt_per_edge : (idx+1)*pkt_per_edge]
        delays = []
        total_bytes = 0
        start, end = None, None
        for pkt in pkts:
            if TCP in pkt and IP in pkt:
                ts = float(pkt.time)
                start = start or ts
                end = ts
                total_bytes += len(pkt)
                delays.append(0.01)  # approximate RTT
        avg_delay = float(sum(delays)/len(delays) if delays else 0.05)
        duration = max(float(end-start if end and start else 1e-6), 1e-6)
        bandwidth = float((total_bytes*8)/duration/1_000_000)
        load = float(len(pkts)/duration)
        edge_metrics[(u,v)] = (avg_delay, bandwidth, load)
        graph[u][v] = (avg_delay, bandwidth, load)
        graph[v][u] = (avg_delay, bandwidth, load)
    return edge_metrics

# -----------------------------
# NETWORKX GRAPH
# -----------------------------
G = nx.Graph()
for u in graph:
    for v in graph[u]:
        G.add_edge(u,v)

# -----------------------------
# GUI
# -----------------------------
def launch_gui(G, graph, edges, pcap_file):
    root = tk.Tk()
    root.title("Adaptive Routing Dashboard")
    root.geometry("1250x750")
    root.configure(bg=BG_COLOR)

    main = tk.Frame(root, bg=BG_COLOR)
    main.pack(fill=tk.BOTH, expand=True)

    # LEFT PANEL
    left = tk.Frame(main, width=400, bg=BG_COLOR)
    left.pack(side=tk.LEFT, fill=tk.Y, padx=10)

    ttk.Label(left, text="Edge Metrics", font=("Arial",14,"bold"),
              foreground=FG_COLOR, background=BG_COLOR).pack(pady=5)

    table = ttk.Treeview(left, columns=("d","bw","l"), show="headings", height=14)
    table.heading("d", text="Delay (s)")
    table.heading("bw", text="Bandwidth (Mbps)")
    table.heading("l", text="Load")
    table.column("d", width=100)
    table.column("bw", width=120)
    table.column("l", width=80)
    table.pack(pady=10)

    # TABLE SORT FUNCTION
    def treeview_sort_column(tv, col, reverse):
        l = [(tv.set(k, col), k) for k in tv.get_children('')]
        try: l.sort(key=lambda t: float(t[0]), reverse=reverse)
        except: l.sort(reverse=reverse)
        for index, (val,k) in enumerate(l):
            tv.move(k, '', index)
        tv.heading(col, command=lambda: treeview_sort_column(tv, col, not reverse))
    for col in ("d","bw","l"):
        table.heading(col, text=col, command=lambda _col=col: treeview_sort_column(table, _col, False))

    path_label = ttk.Label(left, text="Optimal Path", font=("Arial",14,"bold"),
                           foreground=FG_COLOR, background=BG_COLOR)
    path_label.pack(pady=10)
    path_text = ttk.Label(left, text="", font=("Arial",12), foreground=FG_COLOR, background=BG_COLOR)
    path_text.pack()
    cost_label = ttk.Label(left, text="", font=("Arial",12), foreground=FG_COLOR, background=BG_COLOR)
    cost_label.pack(pady=5)

    # CENTER PANEL
    center = tk.Frame(main, bg=BG_COLOR)
    center.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
    fig, ax = plt.subplots(figsize=(8,6))
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(BG_COLOR)
    pos = nx.spring_layout(G, seed=42)
    canvas = FigureCanvasTkAgg(fig, master=center)
    canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

    current_path = []

    # -----------------------------
    # ANIMATE PATH (DARK GREEN EDGES)
    # -----------------------------
    def animate_path(old_path, new_path, traffic_data):
        nonlocal current_path
        if not new_path: return
        for i in range(1, len(new_path)):
            path_to_draw = new_path[:i+1]
            edge_colors = [PATH_EDGE_COLOR]*(i)  # all edges same dark green
            ax.clear()
            nx.draw(G, pos, ax=ax, with_labels=True,
                    node_color=NODE_COLOR,
                    node_size=2200,
                    edge_color=EDGE_COLOR)
            nx.draw_networkx_edges(G, pos,
                                   edgelist=list(zip(path_to_draw, path_to_draw[1:])),
                                   edge_color=edge_colors,
                                   width=4,
                                   ax=ax)
            nx.draw_networkx_nodes(G, pos, nodelist=path_to_draw,
                                   node_color=PATH_NODE_COLOR,
                                   node_size=2200, ax=ax)
            for (u,v),(d,bw,l) in traffic_data.items():
                x = (pos[u][0]+pos[v][0])/2
                y = (pos[u][1]+pos[v][1])/2
                ax.text(x, y,
                        f"d:{d:.3f}\nbw:{bw:.2f}\nl:{l:.1f}",
                        fontsize=8,
                        bbox=dict(boxstyle="round", alpha=0.3, facecolor="#333", edgecolor="#fff"),
                        color="#fff")
            ax.set_title("Optimal Path Highlighted", color=FG_COLOR)
            ax.axis("off")
            canvas.draw()
            root.update()
            time.sleep(0.4)  # slower to see traversal
        current_path = new_path

    # -----------------------------
    # REFRESH FUNCTION
    # -----------------------------
    def refresh(new_pcap=None):
        nonlocal current_path
        pcap_file_path = new_pcap if new_pcap else pcap_file
        traffic_data = extract_edge_metrics_from_pcap(pcap_file_path, edges)
        new_path, total_cost = adaptive_dijkstra(graph,'R1','R5')
        table.delete(*table.get_children())
        for (u,v),(d,bw,l) in traffic_data.items():
            table.insert("", "end", text=f"{u}-{v}", values=(f"{d:.3f}",f"{bw:.2f}",f"{l:.1f}"))
        path_text.config(text=" → ".join(new_path))
        cost_label.config(text=f"Total Cost: {total_cost:.4f}")
        animate_path(current_path,new_path,traffic_data)

    # BUTTONS
    ttk.Button(left, text="🔄 Refresh", command=lambda: refresh()).pack(pady=5)
    def load_new_pcap():
        file_path = filedialog.askopenfilename(filetypes=[("PCAP files","*.pcap *.pcapng")])
        if file_path: refresh(new_pcap=file_path)
    ttk.Button(left, text="📂 Load PCAP", command=load_new_pcap).pack(pady=5)
    def save_graph():
        fig.savefig("network_graph.png", facecolor=BG_COLOR)
        messagebox.showinfo("Saved","Graph saved as network_graph.png")
    ttk.Button(left, text="💾 Save Graph", command=save_graph).pack(pady=5)

    # INITIAL DRAW
    refresh()
    root.mainloop()

# -----------------------------
# LAUNCH GUI
# -----------------------------
pcap_file = "Demo1.pcapng"  # Make sure this file exists in the same folder
launch_gui(G, graph, edges, pcap_file)
