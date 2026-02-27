"""
Vector Store Initialization Script
===================================
Builds and saves the FAISS index from knowledge base chunks.
"""
import sys
from pathlib import Path

# Add app directory to path
sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

from vector_store import VectorStore, load_chunks


def main():
    """Initialize vector store from knowledge base chunks."""
    print("="*60)
    print("Initializing Vector Store")
    print("="*60)
    
    base_dir = Path(__file__).parent.parent
    chunks_dir = base_dir / "knowledge_base" / "raw_chunks"
    store_dir = base_dir / "vector_store"
    
    # Load chunks
    print(f"\nLoading chunks from: {chunks_dir}")
    chunks = load_chunks(chunks_dir)
    
    if not chunks:
        print("ERROR: No chunks found!")
        print("Please run build_knowledge_base.py first.")
        return False
    
    print(f"Loaded {len(chunks)} chunks")
    
    # Initialize vector store
    print("\nInitializing vector store...")
    store = VectorStore(store_path=store_dir)
    
    # Add documents
    store.add_documents(chunks)
    
    # Save index
    print("\nSaving index...")
    store.save("index")
    
    # Verify with test queries
    print("\n" + "="*60)
    print("Testing retrieval...")
    print("="*60)
    
    test_queries = [
        "port scan detection",
        "DDoS attack mitigation",
        "brute force authentication",
        "data exfiltration"
    ]
    
    for query in test_queries:
        print(f"\nQuery: '{query}'")
        results = store.retrieve_top_k(query, k=2)
        for i, result in enumerate(results):
            score = result.get("similarity_score", 0)
            source = result.get("metadata", {}).get("source", "unknown")
            section = result.get("metadata", {}).get("section", "N/A")
            print(f"  {i+1}. [{score:.3f}] {source} - {section}")
    
    # Print stats
    print("\n" + "="*60)
    print("Vector Store Statistics")
    print("="*60)
    stats = store.get_stats()
    print(f"Total documents: {stats['num_documents']}")
    print(f"Embedding model: {stats['embedding_model']}")
    print(f"Using FAISS: {stats['using_faiss']}")
    print("\nDocuments by type:")
    for doc_type, count in stats.get('documents_by_type', {}).items():
        print(f"  - {doc_type}: {count}")
    
    # Success check
    if stats['num_documents'] >= 20:
        print(f"\n✓ Success: Vector store ready with {stats['num_documents']} chunks")
        return True
    else:
        print(f"\n⚠ Warning: Only {stats['num_documents']} chunks (target: ≥20)")
        return True  # Still works, just fewer chunks


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
