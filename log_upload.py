import csv
import io


def parse_csv(content):

    if len(content) > 1024 * 1024:
        raise ValueError("File exceeds 1 MB limit")

    text = content.decode("utf-8-sig")

    reader = csv.DictReader(io.StringIO(text))

    if not reader.fieldnames:
        raise ValueError("Invalid CSV file")

    logs = []

    for row in reader:

        logs.append(dict(row))

        if len(logs) > 1000:
            raise ValueError("Maximum 1000 logs allowed")

    if not logs:
        raise ValueError("CSV file is empty")

    return logs