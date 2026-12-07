from types import SimpleNamespace

from web3.datastructures import AttributeDict

from agenteconomy.indexer import IndexedRegistry, Indexer

CLIENT = "0x" + "Bb" * 20


def feedback_event(index, value, block):
    return AttributeDict(
        {
            "args": AttributeDict(
                {"agentId": 7, "clientAddress": CLIENT, "feedbackIndex": index, "value": value,
                 "valueDecimals": 0, "indexedTag1": "", "tag1": "accuracy", "tag2": "",
                 "endpoint": "", "feedbackURI": "data:x", "feedbackHash": b"\x01" * 32}
            ),
            "blockNumber": block,
            "transactionHash": bytes([index]) * 32,
            "logIndex": 0,
        }
    )  # fmt: skip


class FakeChain:
    def __init__(self):
        self.head = 100
        self.events = {"NewFeedback": [feedback_event(1, 90, 50)], "FeedbackRevoked": []}
        self.calls = []
        names = ("NewFeedback", "FeedbackRevoked")
        self.reputation = SimpleNamespace(events=SimpleNamespace(**{n: n for n in names}))
        self.w3 = SimpleNamespace(eth=self)

    @property
    def block_number(self):
        return self.head

    def _logs(self, event, filters, start, head):
        self.calls.append((event, start, head))
        return [e for e in self.events[event] if start <= e.blockNumber <= head]

    def owner_of(self, agent_id):
        return "0x" + "aa" * 20

    def agent_wallet(self, agent_id):
        return "0x" + "aa" * 20


def test_sync_is_incremental_and_reads_back(tmp_path):
    chain = FakeChain()
    idx = Indexer(chain, tmp_path / "i.sqlite", start_block=10, confirmations=2)
    assert idx.sync([7]) == {7: 1}
    assert chain.calls[0] == ("NewFeedback", 10, 98)
    chain.head = 200
    chain.events["NewFeedback"].append(feedback_event(2, 10, 150))
    chain.events["FeedbackRevoked"].append(
        AttributeDict(
            {
                "args": AttributeDict({"clientAddress": CLIENT, "feedbackIndex": 1}),
                "blockNumber": 160,
            }
        )
    )
    assert idx.sync([7]) == {7: 2}
    assert chain.calls[-1] == ("FeedbackRevoked", 99, 198)  # resumes after the last synced block
    rows = IndexedRegistry(idx).feedback(7)
    assert [(f.index, f.value, f.revoked, f.block) for f in rows] == [
        (1, 90, True, 50),
        (2, 10, False, 150),
    ]
    assert rows[0].client == CLIENT.lower()
    assert idx.transactions(7)[(CLIENT.lower(), 2)] == "0x" + "02" * 32
    assert idx.sync([7]) == {7: 0}  # nothing new, no duplicates
    assert len(IndexedRegistry(idx).feedback(7)) == 2
