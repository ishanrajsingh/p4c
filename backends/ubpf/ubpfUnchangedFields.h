/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef BACKENDS_UBPF_UBPFUNCHANGEDFIELDS_H_
#define BACKENDS_UBPF_UBPFUNCHANGEDFIELDS_H_

#include <map>
#include <optional>
#include <set>
#include <vector>

#include "frontends/common/resolveReferences/referenceMap.h"
#include "frontends/p4/typeMap.h"
#include "ir/ir.h"
#include "ir/visitor.h"

namespace P4::UBPF {

/// Finds the header fields that the deparser does not have to write, because the packet already
/// holds their values at the right place.
///
/// The packet is resized at its start, so a header stays in place if the bytes after it that were
/// parsed are the same as the bytes after it that are emitted. This is the case for a header if
/// - it becomes valid only when the parser extracts it, and is never made invalid or overwritten,
/// - the deparser emits it once,
/// - every header that the deparser emits later is also in place, and
/// - after extracting it, the parser extracts only such later headers, and skips no bytes.
/// Headers before it can change in any way. In a header that is in place, a field is unchanged if
/// nothing in the program writes it. The analysis does not look at which statements can run.
class UnchangedFields : public Inspector {
    /// The names on the way from the headers parameter to a header or field.
    using Path = std::vector<cstring>;
    /// A path, or only its first part if the rest is not known, for example for a stack element.
    struct Location {
        Path path;
        bool exact;
    };

    P4::ReferenceMap *refMap;
    P4::TypeMap *typeMap;
    /// The headers parameters of the parser, the pipeline and the deparser.
    std::set<const IR::IDeclaration *> headersParams;

    /// Everything the program writes, apart from the headers that the parser extracts.
    std::set<Path> written;
    /// What each parser state extracts, in order. No value stands for anything else that moves
    /// the parser forward.
    std::map<const IR::ParserState *, std::vector<std::optional<Path>>> parsed;
    /// The headers that the deparser emits, in order. No value stands for an unknown header.
    std::vector<std::optional<Path>> emitted;
    /// The headers that are at the right place in the packet when the deparser starts.
    std::set<Path> inPlace;

    std::optional<Location> locate(const IR::Expression *expression) const;
    std::optional<Path> locateHeader(const IR::Expression *expression) const;
    void addWrite(const IR::Expression *expression);
    bool isInPlace(const std::vector<std::optional<Path>> &headers, size_t first) const;
    bool isFollowedOnlyByInPlace(const Path &header) const;
    void findHeadersInPlace();

    bool preorder(const IR::BaseAssignmentStatement *statement) override;
    bool preorder(const IR::MethodCallExpression *expression) override;

 public:
    UnchangedFields(P4::ReferenceMap *refMap, P4::TypeMap *typeMap, const IR::P4Parser *parser,
                    const IR::P4Control *pipeline, const IR::P4Control *deparser);

    /// @returns true if the deparser can skip the @p field of the @p header that it emits.
    bool isUnchanged(const IR::Expression *header, cstring field) const;
};

}  // namespace P4::UBPF

#endif /* BACKENDS_UBPF_UBPFUNCHANGEDFIELDS_H_ */
