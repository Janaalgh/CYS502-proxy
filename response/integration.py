
from features.extractor import extract_features, get_session_token
from risk_engine.engine import evaluate_session
from response.handler import process_risk_result, get_last_severity
from risk_engine.revocation import register_session_id


# Location lookups shared between per-request checks
GEO_CACHE = {}


def run_detection_pipeline(db_path=None):
    """
    Connect feature extraction, risk evaluation,
    and automated response.
    """

    print("\nStarting session detection pipeline...")

    # Step 1: Extract session features
    sessions = extract_features(db_path=db_path)

    print(f"Sessions extracted: {len(sessions)}")

    results = []

    # Step 2: Register and evaluate each session
    for session in sessions:

        # Register the session as active
        register_session_id(
            session["session_id"],
            db_path=db_path
        )

        # Evaluate session risk
        risk_result = evaluate_session(session)

        print("\nRisk evaluation completed")
        print(f"Session ID: {risk_result['session_id']}")
        print(f"Risk Score: {risk_result['risk_score']}")
        print(f"Severity: {risk_result['severity']}")

        # Step 3: Perform automated response
        response_result = process_risk_result(
            risk_result,
            db_path=db_path
        )

        results.append({
            "risk_result": risk_result,
            "response_result": response_result
        })

    print("\nDetection pipeline completed.")

    return results


def run_detection_for_cookie(cookie_header, db_path=None):
    """
    Evaluate only the session that sent the current request.
    The proxy calls this for every request, so a hijacked
    session can be stopped before the request reaches the app.
    """

    token = get_session_token(cookie_header)

    if not token:
        return None

    sessions = extract_features(
        db_path=db_path,
        only_token=token,
        geo_cache=GEO_CACHE
    )

    if not sessions:
        return None

    session = sessions[0]

    register_session_id(
        session["session_id"],
        db_path=db_path
    )

    risk_result = evaluate_session(session)

    # Log a response event only when the severity changes
    last_severity = get_last_severity(
        risk_result["session_id"],
        db_path=db_path
    )

    if risk_result["severity"] != last_severity:
        process_risk_result(
            risk_result,
            db_path=db_path
        )

    return risk_result


if __name__ == "__main__":
    run_detection_pipeline()
