#!/usr/bin/env python3
"""
Phishing Email Detection Model
------------------------------
A beginner-friendly machine-learning project using:
- pandas
- scikit-learn
- CountVectorizer
- Multinomial Naive Bayes

Label meaning:
    1 = Phishing email
    0 = Safe / legitimate email

Run:
    python phishing_email_detection.py

Install dependencies:
    pip install pandas scikit-learn
"""

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)


def create_dataset():
    """Create the small demonstration dataset shown in the task tutorial."""
    data = {
        "email": [
            "Congratulations! You've won a lottery. Click here to claim.",
            "Your invoice from our recent purchase is attached.",
            "Urgent: Verify your account immediately!",
            "Hello! Just checking in to see how you're doing.",
            "Important: update your payment information.",
            "Meet your new colleague at the office.",
        ],
        # 1 = Phishing, 0 = Safe
        "label": [1, 0, 1, 0, 1, 0],
    }
    return pd.DataFrame(data)


def main():
    # 1. Load and display the dataset
    df = create_dataset()

    print("\n========== EMAIL DATASET ==========")
    print(df.to_string(index=False))

    # 2. Separate email text (X) and target labels (y)
    X = df["email"]
    y = df["label"]

    # 3. Split data into training and testing sets.
    # Stratify keeps both classes represented in this small test set.
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.33,
        random_state=42,
        stratify=y,
    )

    # 4. Convert email words into numerical features
    vectorizer = CountVectorizer()
    X_train_vectorized = vectorizer.fit_transform(X_train)
    X_test_vectorized = vectorizer.transform(X_test)

    # 5. Create and train the Naive Bayes model
    model = MultinomialNB()
    model.fit(X_train_vectorized, y_train)

    # 6. Predict the labels for the test emails
    y_pred = model.predict(X_test_vectorized)

    # 7. Evaluate the model
    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Safe", "Phishing"],
        zero_division=0,
    )
    matrix = confusion_matrix(y_test, y_pred, labels=[0, 1])

    print("\n========== MODEL RESULTS ==========")
    print(f"Accuracy: {accuracy:.2f} ({accuracy * 100:.1f}%)")

    print("\nClassification Report:")
    print(report)

    print("Confusion Matrix (rows = actual, columns = predicted)")
    print("                 Predicted Safe  Predicted Phishing")
    print(f"Actual Safe          {matrix[0][0]:<14}{matrix[0][1]}")
    print(f"Actual Phishing      {matrix[1][0]:<14}{matrix[1][1]}")

    # 8. Try the trained model with an email entered by the user
    print("\n========== TEST YOUR OWN EMAIL ==========")
    new_email = input("Enter an email message: ").strip()

    if new_email:
        new_email_vectorized = vectorizer.transform([new_email])
        prediction = model.predict(new_email_vectorized)[0]
        probabilities = model.predict_proba(new_email_vectorized)[0]

        if prediction == 1:
            print("\nResult: PHISHING EMAIL")
        else:
            print("\nResult: SAFE / LEGITIMATE EMAIL")

        print(
            "Model confidence for predicted class: "
            f"{max(probabilities) * 100:.1f}%"
        )
        print(
            "Note: This is a small classroom demonstration. "
            "Do not rely on it to decide whether a real email is safe."
        )
    else:
        print("No email entered. Prediction skipped.")


if __name__ == "__main__":
    main()
