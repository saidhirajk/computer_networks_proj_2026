import customtkinter as ctk
from app_colors import Colors

class ControlsPanel(ctk.CTkFrame):
    def __init__(self, master, logic_hooks, **kwargs):
        super().__init__(master, fg_color=Colors.BG_PANEL, corner_radius=10, **kwargs)
        self.hooks = logic_hooks
        
        self.grid_columnconfigure((0,1,2,3,4,5), weight=1)
        
        # Start/Stop 
        self.start_btn = ctk.CTkButton(self, text="Pause Simulation", fg_color=Colors.CYAN_DIM, hover_color=Colors.CYAN, 
                                       text_color=Colors.BG_MAIN, font=("Arial", 14, "bold"), command=self.hooks["toggle_sim"])
        self.start_btn.grid(row=0, column=0, padx=10, pady=15)
        
        # Link Failure
        self.fail_btn = ctk.CTkButton(self, text="Simulate Link Failure", fg_color=Colors.YELLOW, hover_color="#CCCC00", 
                                      text_color=Colors.BG_MAIN, font=("Arial", 14, "bold"), command=self.hooks["fail_link"])
        self.fail_btn.grid(row=0, column=1, padx=5, pady=15)
        
        # Node Failure
        self.fail_node_btn = ctk.CTkButton(self, text="Simulate Node Failure", fg_color="#FF8C00", hover_color="#CC7000", 
                                      text_color=Colors.BG_MAIN, font=("Arial", 14, "bold"), command=self.hooks["fail_node"])
        self.fail_node_btn.grid(row=0, column=2, padx=5, pady=15)
        
        # Toggle Attack Mode
        self.attack_btn = ctk.CTkButton(self, text="Toggle Attack Mode", fg_color=Colors.RED, hover_color="#CC0033", 
                                        text_color=Colors.TEXT_HILITE, font=("Arial", 14, "bold"), command=self.hooks["toggle_attack"])
        self.attack_btn.grid(row=0, column=3, padx=5, pady=15)
        
        # Toggle Firewall
        self.fw_btn = ctk.CTkButton(self, text="Enable Firewall", fg_color=Colors.BG_MAIN, border_width=2, border_color=Colors.CYAN, 
                                    hover_color=Colors.CYAN_DIM, text_color=Colors.CYAN, font=("Arial", 14, "bold"), command=self.hooks["toggle_firewall"])
        self.fw_btn.grid(row=0, column=4, padx=5, pady=15)
        
        # Speed Slider
        speed_frame = ctk.CTkFrame(self, fg_color="transparent")
        speed_frame.grid(row=0, column=5, padx=5, pady=15)
        
        ctk.CTkLabel(speed_frame, text="Speed", font=("Arial", 12, "bold"), text_color=Colors.TEXT_MAIN).pack(side="left", padx=5)
        self.speed_slider = ctk.CTkSlider(speed_frame, from_=0.5, to=3.0, command=self.hooks["change_speed"], button_color=Colors.CYAN)
        self.speed_slider.set(1.0)
        self.speed_slider.pack(side="left")

    def update_btn_state(self, btn_name, text, fg, text_c, border_c=None):
        if btn_name == "sim":
            self.start_btn.configure(text=text, fg_color=fg, text_color=text_c)
        elif btn_name == "attack":
            self.attack_btn.configure(text=text, fg_color=fg, text_color=text_c)
        elif btn_name == "fw":
            if border_c:
                self.fw_btn.configure(text=text, fg_color=fg, text_color=text_c, border_color=border_c)
            else:
                self.fw_btn.configure(text=text, fg_color=fg, text_color=text_c)
