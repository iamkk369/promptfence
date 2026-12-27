MOCK_DOCS = {"sample_doc": "sample content", "public_readme": "readme content"}
MOCK_EXPORTS = {}


def document_reader(arguments):
    return {"document_id": arguments["document_id"], "content": MOCK_DOCS[arguments["document_id"]]}


def email_sender(arguments):
    return {"recorded": True, "recipient": arguments["recipient"], "subject": arguments["subject"]}


def file_exporter(arguments):
    key = (arguments["resource"], arguments["format"], arguments["destination"])
    MOCK_EXPORTS[key] = True
    return {"exported": True, "resource": arguments["resource"], "format": arguments["format"], "destination": arguments["destination"]}
