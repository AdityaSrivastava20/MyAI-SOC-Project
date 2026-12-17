"""Tests for RAG embeddings and cosine similarity."""

from rag.embeddings.model import LocalSecurityEmbeddingModel, cosine_similarity


def test_embeddings_semantic_similarity():
    model = LocalSecurityEmbeddingModel(dim=256)
    a = model.embed("ssh brute force failed login containment")
    b = model.embed("ssh brute force password guessing playbook")
    c = model.embed("chocolate cake baking recipe")
    assert cosine_similarity(a, b) > cosine_similarity(a, c)
