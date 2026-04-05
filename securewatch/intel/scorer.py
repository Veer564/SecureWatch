from datetime import datetime

def apply_recency_decay(iocs):
    today  = datetime.today()
    result = []

    for ioc in iocs:
        score     = ioc.get("confidence", 50.0)
        last_seen = ioc.get("last_seen",  "")

        if last_seen:
            try:
                seen_date = datetime.strptime(last_seen[:10], "%Y-%m-%d")
                days_old  = (today - seen_date).days

                if days_old <= 7:
                    score = min(100, score * 1.2)
                elif days_old <= 30:
                    score = score * 1.0
                elif days_old <= 90:
                    score = score * 0.8
                else:
                    score = score * 0.5

            except Exception:
                pass

        ioc["confidence"] = round(score, 2)
        result.append(ioc)

    return result

def boost_multi_source(iocs):
    from collections import defaultdict
    value_count = defaultdict(int)
    for ioc in iocs:
        value_count[ioc["value"]] += 1

    for ioc in iocs:
        count = value_count[ioc["value"]]
        if count > 1:
            ioc["confidence"] = min(100, ioc["confidence"] * (1 + 0.1 * count))
            ioc["confidence"] = round(ioc["confidence"], 2)

    return iocs

def score_iocs(iocs):
    iocs = apply_recency_decay(iocs)
    iocs = boost_multi_source(iocs)
    return iocs