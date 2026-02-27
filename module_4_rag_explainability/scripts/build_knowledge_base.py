"""
Knowledge Base Builder Script
==============================
Processes cybersecurity documents (MITRE ATT&CK, NIST, SOC Playbooks, CVEs)
into chunks suitable for RAG retrieval.
"""
import json
import re
from pathlib import Path
from typing import List, Dict, Any
import hashlib


class DocumentChunker:
    """Splits documents into overlapping chunks with metadata."""
    
    def __init__(self, chunk_size: int = 400, chunk_overlap: int = 50):
        """
        Initialize chunker.
        
        Args:
            chunk_size: Approximate words per chunk (not tokens for simplicity)
            chunk_overlap: Words of overlap between chunks
        """
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
    
    def estimate_tokens(self, text: str) -> int:
        """Rough token estimate (words * 1.3)."""
        return int(len(text.split()) * 1.3)
    
    def chunk_text(self, text: str, metadata: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Split text into overlapping chunks.
        
        Args:
            text: Document text
            metadata: Document metadata to attach to chunks
            
        Returns:
            List of chunk dictionaries with text and metadata
        """
        # Clean text
        text = re.sub(r'\n{3,}', '\n\n', text)
        
        # Split by sections (## headers) first
        sections = re.split(r'\n(?=## )', text)
        
        chunks = []
        current_chunk = ""
        current_section = metadata.get("title", "Unknown")
        
        for section in sections:
            # Extract section header if present
            header_match = re.match(r'^## (.+?)$', section, re.MULTILINE)
            if header_match:
                current_section = header_match.group(1)
            
            # Split section into paragraphs
            paragraphs = section.split('\n\n')
            
            for para in paragraphs:
                para = para.strip()
                if not para:
                    continue
                
                # Check if adding this paragraph exceeds chunk size
                potential_chunk = current_chunk + "\n\n" + para if current_chunk else para
                
                if len(potential_chunk.split()) > self.chunk_size and current_chunk:
                    # Save current chunk
                    chunk_meta = metadata.copy()
                    chunk_meta["section"] = current_section
                    chunk_meta["chunk_id"] = self._generate_chunk_id(current_chunk)
                    
                    chunks.append({
                        "text": current_chunk.strip(),
                        "metadata": chunk_meta
                    })
                    
                    # Start new chunk with overlap
                    overlap_words = current_chunk.split()[-self.chunk_overlap:]
                    current_chunk = " ".join(overlap_words) + "\n\n" + para
                else:
                    current_chunk = potential_chunk
        
        # Don't forget the last chunk
        if current_chunk.strip():
            chunk_meta = metadata.copy()
            chunk_meta["section"] = current_section
            chunk_meta["chunk_id"] = self._generate_chunk_id(current_chunk)
            
            chunks.append({
                "text": current_chunk.strip(),
                "metadata": chunk_meta
            })
        
        return chunks
    
    def _generate_chunk_id(self, text: str) -> str:
        """Generate unique ID for chunk."""
        return hashlib.md5(text.encode()).hexdigest()[:12]


def extract_metadata_from_filename(filename: str) -> Dict[str, Any]:
    """Extract metadata from filename conventions."""
    metadata = {
        "source": filename,
        "type": "unknown"
    }
    
    # MITRE ATT&CK techniques
    mitre_match = re.match(r'T(\d{4})_(.+)\.md', filename)
    if mitre_match:
        metadata["type"] = "mitre_attack"
        metadata["technique_id"] = f"T{mitre_match.group(1)}"
        metadata["title"] = mitre_match.group(2).replace("_", " ")
        return metadata
    
    # SOC Playbooks
    if filename.startswith("SOC_Playbook"):
        metadata["type"] = "soc_playbook"
        title = filename.replace("SOC_Playbook_", "").replace(".md", "")
        metadata["title"] = title.replace("_", " ")
        return metadata
    
    # NIST documents
    if filename.startswith("NIST"):
        metadata["type"] = "nist_guidance"
        metadata["title"] = filename.replace("_", " ").replace(".md", "")
        return metadata
    
    # CVE examples
    if "CVE" in filename:
        metadata["type"] = "cve"
        metadata["title"] = "CVE Examples"
        return metadata
    
    # Default
    metadata["title"] = filename.replace("_", " ").replace(".md", "")
    return metadata


def process_knowledge_base(
    input_dir: Path,
    output_dir: Path,
    chunk_size: int = 400,
    chunk_overlap: int = 50
) -> Dict[str, Any]:
    """
    Process all documents in knowledge base directory.
    
    Args:
        input_dir: Directory containing markdown documents
        output_dir: Directory to save chunks
        chunk_size: Words per chunk
        chunk_overlap: Overlap words
        
    Returns:
        Summary statistics
    """
    chunker = DocumentChunker(chunk_size, chunk_overlap)
    
    all_chunks = []
    stats = {
        "documents_processed": 0,
        "total_chunks": 0,
        "chunks_by_type": {},
        "files": []
    }
    
    # Find all markdown files
    md_files = list(input_dir.glob("*.md"))
    
    print(f"Found {len(md_files)} documents to process")
    
    for md_file in md_files:
        print(f"Processing: {md_file.name}")
        
        # Read document
        with open(md_file, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Extract metadata
        metadata = extract_metadata_from_filename(md_file.name)
        
        # Chunk document
        chunks = chunker.chunk_text(content, metadata)
        
        # Update stats
        stats["documents_processed"] += 1
        stats["total_chunks"] += len(chunks)
        doc_type = metadata.get("type", "unknown")
        stats["chunks_by_type"][doc_type] = stats["chunks_by_type"].get(doc_type, 0) + len(chunks)
        stats["files"].append({
            "name": md_file.name,
            "chunks": len(chunks),
            "type": doc_type
        })
        
        all_chunks.extend(chunks)
        
        print(f"  → Created {len(chunks)} chunks")
    
    # Save chunks
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # Save individual chunks as JSON
    for i, chunk in enumerate(all_chunks):
        chunk_file = output_dir / f"chunk_{i:04d}.json"
        with open(chunk_file, 'w', encoding='utf-8') as f:
            json.dump(chunk, f, indent=2, ensure_ascii=False)
    
    # Save all chunks in single file (for easy loading)
    all_chunks_file = output_dir / "all_chunks.json"
    with open(all_chunks_file, 'w', encoding='utf-8') as f:
        json.dump(all_chunks, f, indent=2, ensure_ascii=False)
    
    # Save stats
    stats_file = output_dir / "processing_stats.json"
    with open(stats_file, 'w', encoding='utf-8') as f:
        json.dump(stats, f, indent=2)
    
    print(f"\n{'='*50}")
    print("Knowledge Base Processing Complete")
    print(f"{'='*50}")
    print(f"Documents processed: {stats['documents_processed']}")
    print(f"Total chunks created: {stats['total_chunks']}")
    print(f"Chunks by type:")
    for doc_type, count in stats['chunks_by_type'].items():
        print(f"  - {doc_type}: {count}")
    print(f"\nChunks saved to: {output_dir}")
    
    return stats


def main():
    """Main entry point."""
    # Get paths
    base_dir = Path(__file__).parent.parent
    input_dir = base_dir / "knowledge_base"
    output_dir = base_dir / "knowledge_base" / "raw_chunks"
    
    # Process
    stats = process_knowledge_base(
        input_dir=input_dir,
        output_dir=output_dir,
        chunk_size=400,
        chunk_overlap=50
    )
    
    # Verify minimum chunks
    if stats["total_chunks"] < 20:
        print(f"\nWarning: Only {stats['total_chunks']} chunks created. Target is ≥20.")
    else:
        print(f"\n✓ Success: {stats['total_chunks']} chunks created (target: ≥20)")
    
    return stats


if __name__ == "__main__":
    main()
