# security_log_analyzer.py
# Analyze login records and detect suspicious activity



def read_file():

    """ Read the records from the file"""
    records = []

    try:
        with open("events.txt", "r") as file:

            line = file.readline()

            while line != "":
                records.append(line)
                line = file.readline()

        if len(records) == 0:
            print("The file is empty.")

        return records

    except FileNotFoundError:
        print("Error: events.txt was not found.")
        return None



def extract_data(line):
    """Extract the data from each record"""

    username = ""
    ip = ""
    status = ""
    commas = 0
    i = 0

    while i < len(line):

        if line[i] == ",":
            commas += 1

        elif commas == 0:
            username += line[i]

        elif commas == 1:
            ip += line[i]

        else:
            status += line[i]

        i += 1

    username = username.strip()
    ip = ip.strip()
    status = status.strip()

    return [username, ip, status, commas]



def is_valid(username, ip, status, commas):
    """Check if the record is valid"""

    # A damaged character can appear when reading a corrupted file.
    if "\ufffd" in username or "\ufffd" in ip:
        return False

    if commas != 2:
        return False

    if username == "" or ip == "" or status == "":
        return False

    if status != "SUCCESS" and status != "FAILED":
        return False

    return True



def analyze_records(records):
    """Count successful and failed login attemp"""

    login_count = {"SUCCESS": 0, "FAILED": 0}

    failed_users = {}
    failed_ips = {}

    valid = 0
    invalid = 0

    with open("invalid_events.txt", "w") as file:

        for line in records:

            data = extract_data(line)

            username = data[0]
            ip = data[1]
            status = data[2]
            commas = data[3]

            if is_valid(username, ip, status, commas):

                valid += 1

                if status == "SUCCESS":
                    login_count["SUCCESS"] += 1

                else:
                    login_count["FAILED"] += 1

                    if username in failed_users:
                        failed_users[username] += 1
                    else:
                        failed_users[username] = 1

                    if ip in failed_ips:
                        failed_ips[ip] += 1
                    else:
                        failed_ips[ip] = 1

            else:
                invalid += 1
                file.write(line)

    return [valid, invalid, login_count, failed_users, failed_ips]


def find_suspicious(failed_attempts, threshold):
    """ Find suspicious users or IP addresses"""
    suspicious = []

    for key in failed_attempts:

        if failed_attempts[key] >= threshold:
            suspicious.append(key)

    return suspicious




def failure_percentage(failed, valid):
    """Calculate the percentage of failed logins """

    if valid == 0:
        return "0.00"

    
    number = (failed * 10000 + valid // 2) // valid

    whole = number // 100
    decimal = number % 100

    if decimal < 10:
        return str(whole) + ".0" + str(decimal)

    return str(whole) + "." + str(decimal)



def highest_failed(failed_users):
    """Find users with the highest number of failed attempts"""

    highest = 0
    names = []

    for username in failed_users:

        if failed_users[username] > highest:
            highest = failed_users[username]

    for username in failed_users:

        if failed_users[username] == highest:
            names.append(username)

    return [names, highest]


# Write the analysis results to the report
def write_report(records, results, threshold):
    """Write the analysis results to the report"""

    valid = results[0]
    invalid = results[1]
    login_count = results[2]
    failed_users = results[3]
    failed_ips = results[4]

    success = login_count["SUCCESS"]
    failed = login_count["FAILED"]

    percentage = failure_percentage(failed, valid)

    suspicious_users = find_suspicious(failed_users, threshold)
    suspicious_ips = find_suspicious(failed_ips, threshold)

    highest_data = highest_failed(failed_users)

    names = highest_data[0]
    highest = highest_data[1]

    with open("security_report.txt", "w", encoding="utf-8") as file:

        file.write("========== SECURITY LOG REPORT ==========\n\n")

        file.write("Total Records: " + str(len(records)) + "\n")
        file.write("Valid Records: " + str(valid) + "\n")
        file.write("Invalid Records: " + str(invalid) + "\n\n")

        file.write("Successful Logins: " + str(success) + "\n")
        file.write("Failed Logins: " + str(failed) + "\n")
        file.write("Failure Percentage: " + percentage + "%\n\n")

        file.write("FAILED ATTEMPTS BY USER\n")

        for username in failed_users:

            file.write(username + ": " +
                       str(failed_users[username]) + "\n")

        file.write("\nFAILED ATTEMPTS BY IP ADDRESS\n")

        for ip in failed_ips:

            file.write(ip + ": " +
                       str(failed_ips[ip]) + "\n")

        file.write("\nSUSPICIOUS ACTIVITY\n")

        for username in suspicious_users:
            file.write("Suspicious User: " + username + "\n")

        for ip in suspicious_ips:
            file.write("Suspicious IP: " + ip + "\n")

        if len(names) == 0:
            file.write("Highest Failed Attempts: None\n")

        else:
            for username in names:

                file.write("Highest Failed Attempts: " +
                           username + " (" + str(highest) + ")\n")

        if len(suspicious_users) > 0 or len(suspicious_ips) > 0:

            file.write("\nSecurity Alert: Suspicious activity detected!\n")

        else:
            file.write("\nNo suspicious activity detected.\n")

        file.write("=========================================\n")



def display_report():
    """Display the security report"""

    try:
        with open("security_report.txt", "r", encoding="utf-8") as file:

            report = file.read()
            print(report)

    except FileNotFoundError:
        print("The security report was not found.")


def main():

    threshold = 3
    results = None

    while True:

        print("\n===== SECURITY LOG ANALYZER =====")
        print()
        print("1. Analyze a log file")
        print("2. Display the security report")
        print("3. Display suspicious users")
        print("4. Change the failed login threshold")
        print("5. Exit")

        choice = input("\nEnter your choice: ").strip()

        if choice == "1":

            records = read_file()

            if records is not None:

                results = analyze_records(records)

                write_report(records, results, threshold)

                print("Analysis completed.")
                print("The report has been saved.")

            else:
                results = None

        elif choice == "2":

            if results is None:
                print("Please analyze the file first.")

            else:
                display_report()

        elif choice == "3":

            if results is None:
                print("Please analyze the file first.")

            else:

                failed_users = results[3]

                suspicious_users = find_suspicious(
                    failed_users, threshold
                )

                if len(suspicious_users) == 0:
                    print("No suspicious users found.")

                else:

                    print("\nSuspicious Users:")

                    for username in suspicious_users:
                        print(username)

        elif choice == "4":

            print("Current threshold:", threshold)

            try:

                new_threshold = int(input("Enter new threshold: "))

                if new_threshold > 0:

                    threshold = new_threshold

                    print("Threshold changed successfully.")

                    if results is not None:
                        write_report(records, results, threshold)

                else:
                    print("Please enter a number greater than zero.")

            except ValueError:
                print("Please enter a valid integer.")

        elif choice == "5":

            print("Goodbye!")
            break

        else:
            print("Invalid choice. Please try again.")


main()