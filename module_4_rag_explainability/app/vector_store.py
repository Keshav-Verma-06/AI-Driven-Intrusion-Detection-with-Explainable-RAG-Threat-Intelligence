"""
Vector Store Module
===================
Embeds and indexes knowledge base chunks using FAISS and sentence-transformers.
"""
import json
import pickle
from pathlib import Path
from typing import List, Dict, Any, Optional
import numpy as np

try:
    import faiss
except ImportError:
    faiss = None
    print("Warning: FAISS not installed. Using numpy fallback.")

from sentence_transformers import SentenceTransformer


class VectorStore:
    """
    Vector store for semantic search over knowledge base chunks.
    
    Uses sentence-transformers for embeddings and FAISS for efficient similarity search.
    Falls back to numpy if FAISS is not available.
    """
    
    def __init__(
        self,
        embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2",
        embedding_dim: int = 384,
        store_path: Optional[Path] = None
    ):
        """
        Initialize vector store.
        
        Args:
            embedding_model: HuggingFace model name for embeddings
            embedding_dim: Dimension of embedding vectors
            store_path: Path to persist index
        """
        self.embedding_model_name = embedding_model
        self.embedding_dim = embedding_dim
        self.store_path = store_path or Path(__file__).parent.parent / "vector_store"
        
        # Load embedding model
        print(f"Loading embedding model: {embedding_model}")
        self.encoder = SentenceTransformer(embedding_model)
        
        # Initialize FAISS index
        self.index = None
        self.documents: List[Dict[str, Any]] = []
        self.embeddings: Optional[np.ndarray] = None
        
        # Ensure store path exists
        self.store_path.mkdir(parents=True, exist_ok=True)
    
    def add_documents(self, documents: List[Dict[str, Any]]) -> int:
        """
        Add documents to the vector store.
        
        Args:
            documents: List of dicts with 'text' and 'metadata' keys
            
        Returns:
            Number of documents added
        """
        if not documents:
            return 0
        
        # Extract texts for embedding
        texts = [doc["text"] for doc in documents]
        
        # Compute embeddings
        print(f"Computing embeddings for {len(texts)} documents...")
        embeddings = self.encoder.encode(
            texts,
            show_progress_bar=True,
            convert_to_numpy=True,
            normalize_embeddings=True  # For cosine similarity
        )
        
        # Store documents
        start_idx = len(self.documents)
        self.documents.extend(documents)
        
        # Add to index
        if faiss is not None:
            if self.index is None:
                # Create new index (using Inner Product for normalized vectors = cosine)
                self.index = faiss.IndexFlatIP(self.embedding_dim)
            
            self.index.add(embeddings.astype(np.float32))
        else:
            # Numpy fallback
            if self.embeddings is None:
                self.embeddings = embeddings
            else:
                self.embeddings = np.vstack([self.embeddings, embeddings])
        
        print(f"Added {len(documents)} documents to vector store (total: {len(self.documents)})")
        return len(documents)
    
    def retrieve(
        self,
        query: str,
        k: int = 3,
        threshold: float = 0.0
    ) -> List[Dict[str, Any]]:
        """
        Retrieve most similar documents to query.
        
        Args:
            query: Search query
            k: Number of results to return
            threshold: Minimum similarity threshold
            
        Returns:
            List of documents with similarity scores
        """
        if not self.documents:
            return []
        
        # Embed query
        query_embedding = self.encoder.encode(
            [query],
            convert_to_numpy=True,
            normalize_embeddings=True
        )[0]
        
        # Search
        if faiss is not None and self.index is not None:
            scores, indices = self.index.search(
                query_embedding.reshape(1, -1).astype(np.float32),
                min(k, len(self.documents))
            )
            scores = scores[0]
            indices = indices[0]
        else:
            # Numpy fallback - cosine similarity
            similarities = np.dot(self.embeddings, query_embedding)
            indices = np.argsort(similarities)[::-1][:k]
            scores = similarities[indices]
        
        # Build results
        results = []
        for idx, score in zip(indices, scores):
            if idx < 0 or score < threshold:
                continue
            
            doc = self.documents[idx].copy()
            doc["similarity_score"] = float(score)
            results.append(doc)
        
        return results
    
    def retrieve_top_k(self, query: str, k: int = 3) -> List[Dict[str, Any]]:
        """
        Retrieve top-k most similar documents.
        
        Convenience wrapper for retrieve().
        
        Args:
            query: Search query
            k: Number of results
            
        Returns:
            List of document dicts with text, metadata, and similarity_score
        """
        return self.retrieve(query, k=k)
    
    def save(self, prefix: str = "index") -> None:
        """
        Save index and metadata to disk.
        
        Args:
            prefix: Filename prefix
        """
        # Save FAISS index
        if faiss is not None and self.index is not None:
            index_path = self.store_path / f"{prefix}.faiss"
            faiss.write_index(self.index, str(index_path))
            print(f"Saved FAISS index to: {index_path}")
        else:
            # Save numpy embeddings
            embeddings_path = self.store_path / f"{prefix}_embeddings.npy"
            np.save(embeddings_path, self.embeddings)
            print(f"Saved embeddings to: {embeddings_path}")
        
        # Save documents/metadata
        metadata_path = self.store_path / f"{prefix}_metadata.pkl"
        with open(metadata_path, 'wb') as f:
            pickle.dump(self.documents, f)
        print(f"Saved metadata to: {metadata_path}")
        
        # Save config
        config = {
            "embedding_model": self.embedding_model_name,
            "embedding_dim": self.embedding_dim,
            "num_documents": len(self.documents),
            "use_faiss": faiss is not None
        }
        config_path = self.store_path / f"{prefix}_config.json"
        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)
    
    def load(self, prefix: str = "index") -> bool:
        """
        Load index and metadata from disk.
        
        Args:
            prefix: Filename prefix
            
        Returns:
            True if successful, False otherwise
        """
        try:
            # Load documents/metadata
            metadata_path = self.store_path / f"{prefix}_metadata.pkl"
            with open(metadata_path, 'rb') as f:
                self.documents = pickle.load(f)
            
            # Load FAISS index or embeddings
            index_path = self.store_path / f"{prefix}.faiss"
            embeddings_path = self.store_path / f"{prefix}_embeddings.npy"
            
            if faiss is not None and index_path.exists():
                self.index = faiss.read_index(str(index_path))
                print(f"Loaded FAISS index with {self.index.ntotal} vectors")
            elif embeddings_path.exists():
                self.embeddings = np.load(embeddings_path)
                print(f"Loaded embeddings with shape {self.embeddings.shape}")
            else:
                print("No index found")
                return False
            
            print(f"Loaded {len(self.documents)} documents from vector store")
            return True
            
        except Exception as e:
            print(f"Error loading vector store: {e}")
            return False
    
    def get_stats(self) -> Dict[str, Any]:
        """Get vector store statistics."""
        stats = {
            "num_documents": len(self.documents),
            "embedding_model": self.embedding_model_name,
            "embedding_dim": self.embedding_dim,
            "using_faiss": faiss is not None and self.index is not None
        }
        
        if self.documents:
            # Count documents by type
            types = {}
            for doc in self.documents:
                doc_type = doc.get("metadata", {}).get("type", "unknown")
                types[doc_type] = types.get(doc_type, 0) + 1
            stats["documents_by_type"] = types
        
        return stats


def load_chunks(chunks_dir: Path) -> List[Dict[str, Any]]:
    """
    Load chunks from directory.
    
    Args:
        chunks_dir: Directory containing chunk JSON files
        
    Returns:
        List of chunk dictionaries
    """
    # Try loading all_chunks.json first
    all_chunks_file = chunks_dir / "all_chunks.json"
    if all_chunks_file.exists():
        with open(all_chunks_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    
    # Fall back to individual files
    chunks = []
    for chunk_file in sorted(chunks_dir.glob("chunk_*.json")):
        with open(chunk_file, 'r', encoding='utf-8') as f:
            chunks.append(json.load(f))
    
    return chunks


# Global vector store instance
_vector_store: Optional[VectorStore] = None


def get_vector_store() -> VectorStore:
    """Get or create global vector store instance."""
    global _vector_store
    if _vector_store is None:
        _vector_store = VectorStore()
        # Try to load existing index
        _vector_store.load()
    return _vector_store


def init_vector_store(force_rebuild: bool = False) -> VectorStore:
    """
    Initialize vector store, building index if needed.
    
    Args:
        force_rebuild: If True, rebuild even if index exists
        
    Returns:
        VectorStore instance
    """
    store = VectorStore()
    
    # Check if index exists
    index_path = store.store_path / "index.faiss"
    metadata_path = store.store_path / "index_metadata.pkl"
    
    if not force_rebuild and index_path.exists() and metadata_path.exists():
        print("Loading existing vector store...")
        store.load()
        return store
    
    # Build new index
    print("Building new vector store...")
    
    chunks_dir = store.store_path.parent / "knowledge_base" / "raw_chunks"
    chunks = load_chunks(chunks_dir)
    
    if not chunks:
        print("No chunks found. Run build_knowledge_base.py first.")
        return store
    
    store.add_documents(chunks)
    store.save()
    
    return store
