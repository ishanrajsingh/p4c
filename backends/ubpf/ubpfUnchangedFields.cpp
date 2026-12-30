// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include "ubpfUnchangedFields.h"

#include <algorithm>

#include "frontends/p4/coreLibrary.h"
#include "frontends/p4/methodInstance.h"

namespace P4::UBPF {

UnchangedFields::UnchangedFields(P4::ReferenceMap *refMap, P4::TypeMap *typeMap,
                                 const IR::P4Parser *parser, const IR::P4Control *pipeline,
                                 const IR::P4Control *deparser)
    : refMap(refMap), typeMap(typeMap) {
    CHECK_NULL(refMap);
    CHECK_NULL(typeMap);
    setName("UnchangedFields");
    // The same node can be a part of several parser states.
    visitDagOnce = false;

    headersParams.insert(parser->getApplyParameters()->getParameter(1));
    headersParams.insert(pipeline->getApplyParameters()->getParameter(0));
    headersParams.insert(deparser->getApplyParameters()->getParameter(1));
    parser->apply(*this);
    pipeline->apply(*this);
    deparser->apply(*this);
    findHeadersInPlace();
}

std::optional<UnchangedFields::Location> UnchangedFields::locate(
    const IR::Expression *expression) const {
    if (const auto *path = expression->to<IR::PathExpression>()) {
        if (headersParams.count(refMap->getDeclaration(path->path, true)) == 0) return std::nullopt;
        return Location{{}, true};
    }
    if (const auto *member = expression->to<IR::Member>()) {
        auto location = locate(member->expr);
        if (!location || !location->exact) return location;
        if (typeMap->getType(member->expr, true)->is<IR::Type_StructLike>()) {
            location->path.push_back(member->member.name);
        } else {
            location->exact = false;
        }
        return location;
    }
    const IR::Expression *base = nullptr;
    if (const auto *index = expression->to<IR::ArrayIndex>()) {
        base = index->left;
    } else if (const auto *slice = expression->to<IR::AbstractSlice>()) {
        base = slice->e0;
    } else {
        return std::nullopt;
    }
    auto location = locate(base);
    if (location) location->exact = false;
    return location;
}

std::optional<UnchangedFields::Path> UnchangedFields::locateHeader(
    const IR::Expression *expression) const {
    const auto *type = typeMap->getType(expression, true)->to<IR::Type_Header>();
    if (type == nullptr || type->width_bits() % 8 != 0) return std::nullopt;
    auto location = locate(expression);
    if (!location || !location->exact) return std::nullopt;
    return location->path;
}

void UnchangedFields::addWrite(const IR::Expression *expression) {
    if (auto location = locate(expression)) written.insert(location->path);
}

bool UnchangedFields::preorder(const IR::BaseAssignmentStatement *statement) {
    addWrite(statement->left);
    return true;
}

bool UnchangedFields::preorder(const IR::MethodCallExpression *expression) {
    const auto &p4lib = P4::P4CoreLibrary::instance();
    auto instance = P4::MethodInstance::resolve(expression, refMap, typeMap);

    if (const auto *builtIn = instance->to<P4::BuiltInMethod>()) {
        if (builtIn->name != IR::Type_Header::isValid) addWrite(builtIn->appliedTo);
        return true;
    }

    if (const auto *method = instance->to<P4::ExternMethod>()) {
        cstring externName = method->originalExternType->name.name;
        cstring name = method->method->name.name;
        if (externName == p4lib.packetOut.name && name == p4lib.packetOut.emit.name) {
            emitted.push_back(locateHeader(expression->arguments->at(0)->expression));
            return true;
        }
        if (externName == p4lib.packetIn.name) {
            if (name == p4lib.packetIn.lookahead.name || name == p4lib.packetIn.length.name) {
                return true;
            }
            std::optional<Path> header;
            if (name == p4lib.packetIn.extract.name) {
                const auto *destination = expression->arguments->at(0)->expression;
                if (expression->arguments->size() == 1) header = locateHeader(destination);
                if (!header) addWrite(destination);
            }
            parsed[findContext<IR::ParserState>()].push_back(header);
            return true;
        }
    }

    for (const auto *param : instance->substitution.getParametersInArgumentOrder()) {
        if (param->hasOut()) addWrite(instance->substitution.lookup(param)->expression);
    }
    return true;
}

bool UnchangedFields::isInPlace(const std::vector<std::optional<Path>> &headers,
                                size_t first) const {
    return std::all_of(headers.begin() + first, headers.end(), [this](const auto &header) {
        return header && inPlace.count(*header) != 0;
    });
}

bool UnchangedFields::isFollowedOnlyByInPlace(const Path &header) const {
    std::vector<const IR::ParserState *> toVisit;
    std::set<const IR::ParserState *> visited;
    auto addNextStates = [&](const IR::ParserState *state) {
        const auto *next = state->selectExpression;
        if (next == nullptr) return;
        auto add = [&](const IR::PathExpression *path) {
            const auto *decl = refMap->getDeclaration(path->path, true)->to<IR::ParserState>();
            if (visited.insert(decl).second) toVisit.push_back(decl);
        };
        if (const auto *select = next->to<IR::SelectExpression>()) {
            for (const auto *selectCase : select->selectCases) add(selectCase->state);
        } else {
            add(next->checkedTo<IR::PathExpression>());
        }
    };

    for (const auto &[state, headers] : parsed) {
        for (size_t i = 0; i < headers.size(); i++) {
            if (headers[i] != header) continue;
            if (!isInPlace(headers, i + 1)) return false;
            addNextStates(state);
        }
    }
    while (!toVisit.empty()) {
        const auto *state = toVisit.back();
        toVisit.pop_back();
        auto it = parsed.find(state);
        if (it != parsed.end() && !isInPlace(it->second, 0)) return false;
        addNextStates(state);
    }
    return true;
}

void UnchangedFields::findHeadersInPlace() {
    // Start at the last header, since a header depends on those that the deparser emits later.
    for (auto it = emitted.rbegin(); it != emitted.rend(); ++it) {
        const auto &header = *it;
        if (!header || std::count(emitted.begin(), emitted.end(), header) != 1) return;
        // Writing a part of the header leaves it in place, writing all of it may not.
        for (Path outer = *header;; outer.pop_back()) {
            if (written.count(outer) != 0) return;
            if (outer.empty()) break;
        }
        if (!isFollowedOnlyByInPlace(*header)) return;
        inPlace.insert(*header);
    }
}

bool UnchangedFields::isUnchanged(const IR::Expression *header, cstring field) const {
    auto path = locateHeader(header);
    if (!path || inPlace.count(*path) == 0) return false;
    path->push_back(field);
    return std::none_of(written.begin(), written.end(), [&path](const Path &write) {
        return std::equal(write.begin(), write.begin() + std::min(write.size(), path->size()),
                          path->begin());
    });
}

}  // namespace P4::UBPF
