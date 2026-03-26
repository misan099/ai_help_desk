import streamlit as st

st.title("AI Help Desk Chatbot")

user_input = st.text_area("Describe your IT problem")

def chatbot_reply(text):
    text = text.lower()

    category = "General IT"
    priority = "Low"
    cause = "General system issue."
    steps = ["Restart the device.", "Check the settings.", "Contact IT support if needed."]
    summary = "This looks like a general IT problem."

    if "password" in text or "login" in text or "account" in text:
        category = "Account Security"
        priority = "High"
        cause = "The user may have incorrect login details or an account access issue."
        steps = [
            "Check your username and password.",
            "Try resetting your password.",
            "Make sure caps lock is off."
        ]
        summary = "This looks like an account access problem."

    elif "wifi" in text or "internet" in text or "vpn" in text or "network" in text:
        category = "Network"
        priority = "Medium"
        cause = "There may be a network or connection issue."
        steps = [
            "Check if your internet is connected.",
            "Restart the router or reconnect to VPN.",
            "Try opening another website or service."
        ]
        summary = "This looks like a network-related problem."

    elif "email" in text or "suspicious" in text or "phishing" in text or "link" in text:
        category = "Phishing"
        priority = "High"
        cause = "The message may be a phishing attempt."
        steps = [
            "Do not click the link.",
            "Do not enter your password.",
            "Report the email to IT or security staff."
        ]
        summary = "This looks like a suspicious email or phishing issue."

    elif "virus" in text or "malware" in text or "popup" in text or "slow" in text:
        category = "Malware"
        priority = "High"
        cause = "The device may be infected or running harmful software."
        steps = [
            "Disconnect from the internet if needed.",
            "Run antivirus or security scan.",
            "Avoid downloading unknown files."
        ]
        summary = "This may be a malware-related issue."

    return category, priority, cause, steps, summary

if st.button("Analyze"):
    if user_input.strip() == "":
        st.write("Please enter a problem first.")
    else:
        category, priority, cause, steps, summary = chatbot_reply(user_input)

        st.subheader("Result")
        st.write("Category:", category)
        st.write("Priority:", priority)

        st.subheader("Possible Cause")
        st.write(cause)

        st.subheader("Steps to Try")
        for step in steps:
            st.write("-", step)

        st.subheader("Summary")
        st.write(summary)