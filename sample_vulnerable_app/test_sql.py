import sqlite3

username = input("Enter username: ")

connection = sqlite3.connect("users.db")

query = "SELECT * FROM users WHERE username = '" + username + "'"

result = connection.execute(query)

print(result.fetchall())