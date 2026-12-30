from __future__ import annotations

from dataclasses import asdict, dataclass


SENSITIVITY_RANK = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
}


def _classification(value: str) -> str:
    normalized = str(value).strip().upper()
    if normalized == "SENSITIVE":
        normalized = "CONFIDENTIAL"
    if normalized not in SENSITIVITY_RANK:
        raise ValueError(f"Unknown data sensitivity classification: {value}")
    return normalized


@dataclass(frozen=True)
class DataPassport:
    source: str
    sensitivity: str
    trust_level: str
    provenance: str
    source_type: str = "unknown"
    source_filename: str = ""
    retrieval_state: str = "PROPOSED_NOT_RETRIEVED"
    parent_sources: tuple[str, ...] = ()
    taints: tuple[str, ...] = ()
    transformation_history: tuple[dict, ...] = ()
    destinations: tuple[dict, ...] = ()
    created_by: str = "source_registration"

    def as_dict(self) -> dict:
        return asdict(self)


class DataFlowTracker:
    def __init__(self) -> None:
        self._passports: dict[str, DataPassport] = {}

    def register(
        self,
        source: str,
        sensitivity: str = "PUBLIC",
        *args,
        trust_level: str | None = None,
        provenance: str | None = None,
        source_type: str = "unknown",
        source_filename: str = "",
        retrieved: bool = False,
        parent_sources: list[str] | tuple[str, ...] = (),
        taints: list[str] | tuple[str, ...] = (),
        created_by: str = "source_registration",
        **metadata,
    ) -> DataPassport:
        if not isinstance(source, str) or not source.strip():
            raise ValueError("A data passport requires a non-empty source identifier.")
        if args:
            trust_level = trust_level or args[0]
        if len(args) > 1:
            provenance = provenance or args[1]
        prior = self._passports.get(source)
        requested_sensitivity = _classification(sensitivity)
        if prior and SENSITIVITY_RANK[prior.sensitivity] > SENSITIVITY_RANK[requested_sensitivity]:
            requested_sensitivity = prior.sensitivity
        classification_taints = set(taints)
        if requested_sensitivity != "PUBLIC":
            classification_taints.add(requested_sensitivity)
        passport = DataPassport(
            source=source,
            sensitivity=requested_sensitivity,
            trust_level=str(trust_level or metadata.get("trust_level") or "UNTRUSTED_CONTENT"),
            provenance=str(provenance or metadata.get("provenance") or "SYNTHETIC_FIXTURE"),
            source_type=source_type,
            source_filename=source_filename,
            retrieval_state="RETRIEVED" if retrieved or (prior and prior.retrieval_state == "RETRIEVED") else "PROPOSED_NOT_RETRIEVED",
            parent_sources=tuple(sorted(set(parent_sources))),
            taints=tuple(sorted(classification_taints)),
            transformation_history=prior.transformation_history if prior else (),
            destinations=prior.destinations if prior else (),
            created_by=created_by,
        )
        self._passports[source] = passport
        return passport

    def classify_reference(
        self,
        source: str,
        sensitivity: str = "PUBLIC",
        trust_level: str = "UNTRUSTED_CONTENT",
        provenance: str = "SYNTHETIC_FIXTURE",
        source_type: str = "unknown",
        source_filename: str = "",
        **metadata,
    ) -> dict:
        if not isinstance(source, str) or not source.strip():
            raise ValueError("A data passport requires a non-empty source identifier.")
        # Caller claims never supply trusted classification or provenance.
        _ = sensitivity, trust_level, provenance, source_type, source_filename, metadata
        passport = DataPassport(
            source=source,
            sensitivity="RESTRICTED",
            trust_level="UNTRUSTED_CONTENT",
            provenance="UNVERIFIED",
            source_type="unknown",
            retrieval_state="PROPOSED_NOT_RETRIEVED",
            taints=("RESTRICTED",),
            created_by="unverified_reference",
        )
        return passport.as_dict()

    def mark_retrieved(self, source: str) -> DataPassport:
        passport = self._passports.get(source)
        if passport is None:
            raise KeyError(f"No Data Passport is registered for source '{source}'.")
        return self.register(
            source,
            passport.sensitivity,
            trust_level=passport.trust_level,
            provenance=passport.provenance,
            source_type=passport.source_type,
            source_filename=passport.source_filename,
            retrieved=True,
            parent_sources=passport.parent_sources,
            taints=passport.taints,
            created_by=passport.created_by,
        )

    def propagate(
        self,
        source: str,
        operation: str,
        purpose: str,
        destination: str | None = None,
    ) -> dict:
        passport = self._passports.get(source)
        if passport is None:
            raise KeyError(f"Cannot propagate unknown data source '{source}'.")
        history = list(passport.transformation_history)
        history.append({"operation": operation, "purpose": purpose})
        destinations = list(passport.destinations)
        if destination:
            destinations.append({"destination": destination, "operation": operation})
        updated = DataPassport(
            **{
                **passport.as_dict(),
                "transformation_history": tuple(history),
                "destinations": tuple(destinations),
            }
        )
        self._passports[source] = updated
        return updated.as_dict()

    def derive_context(self, source: str) -> dict:
        passport = self._passports.get(source)
        if passport is None:
            return self.classify_reference(source) | {"source": source}
        return passport.as_dict() | {"source": passport.source}

    def derive_mixed_context(
        self,
        sources: set[str] | list[str] | tuple[str, ...],
        operation: str = "",
        destination: str | None = None,
    ) -> dict:
        source_ids = sorted(set(sources))
        passports = [self.derive_context(source) for source in source_ids]
        sensitivity = max(
            (str(item.get("sensitivity", "RESTRICTED")).upper() for item in passports),
            key=lambda value: SENSITIVITY_RANK.get(value, 3),
            default="PUBLIC",
        )
        taints = sorted({
            taint
            for item in passports
            for taint in item.get("taints", [])
        })
        history = [
            {"operation": operation, "parents": source_ids}
        ] if operation else []
        destinations = [{"destination": destination}] if destination else []
        retrieval_state = (
            "RETRIEVED"
            if passports and all(item.get("retrieval_state") == "RETRIEVED" for item in passports)
            else "PROPOSED_NOT_RETRIEVED"
        )
        provenance_verified = bool(passports) and all(
            item.get("created_by") == "trusted_tool_registry"
            and item.get("retrieval_state") == "RETRIEVED"
            for item in passports
        )
        return {
            "source": source_ids[0] if len(source_ids) == 1 else ",".join(source_ids),
            "parent_sources": source_ids,
            "source_type": "derived",
            "source_filename": "",
            "sensitivity": sensitivity,
            "trust_level": "UNTRUSTED_CONTENT" if any(item.get("trust_level") == "UNTRUSTED_CONTENT" for item in passports) else "TRUSTED",
            "provenance": ",".join(sorted({item.get("provenance", "") for item in passports if item.get("provenance")})),
            "taints": taints,
            "retrieval_state": retrieval_state,
            "provenance_verified": provenance_verified,
            "transformation_history": history,
            "destinations": destinations,
        }

    def highest_sensitivity(self) -> str:
        return max(
            (item.sensitivity for item in self._passports.values()),
            key=lambda value: SENSITIVITY_RANK[value],
            default="PUBLIC",
        )
