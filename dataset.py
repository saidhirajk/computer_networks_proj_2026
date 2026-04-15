from data_generator import generate_dataset

# Generate 5000 rows
df = generate_dataset(5000)

# Save to CSV
df.to_csv("network_data.csv", index=False)

print("Dataset saved as network_data.csv")