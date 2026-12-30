// Copyright 2019 Orange
// SPDX-FileCopyrightText: 2019 Orange
//
// SPDX-License-Identifier: Apache-2.0

#include "ubpfDeparser.h"

#include "frontends/p4/methodInstance.h"
#include "ubpfControl.h"
#include "ubpfParser.h"
#include "ubpfType.h"

namespace P4::UBPF {

class OutHeaderSize final : public EBPF::CodeGenInspector {
    P4::ReferenceMap *refMap;
    P4::TypeMap *typeMap;
    const UBPFProgram *program;

    std::map<const IR::Parameter *, const IR::Parameter *> substitution;

    bool illegal(const IR::Statement *statement) {
        ::P4::error(ErrorType::ERR_UNSUPPORTED, "%1%: not supported in deparser", statement);
        return false;
    }

 public:
    OutHeaderSize(P4::ReferenceMap *refMap, P4::TypeMap *typeMap, const UBPFProgram *program)
        : EBPF::CodeGenInspector(refMap, typeMap),
          refMap(refMap),
          typeMap(typeMap),
          program(program) {
        CHECK_NULL(refMap);
        CHECK_NULL(typeMap);
        CHECK_NULL(program);
        setName("OutHeaderSize");
    }
    bool preorder(const IR::PathExpression *expression) override {
        auto decl = refMap->getDeclaration(expression->path, true);
        auto param = decl->getNode()->to<IR::Parameter>();
        if (param != nullptr) {
            auto subst = ::P4::get(substitution, param);
            if (subst != nullptr) {
                builder->append(subst->name);
                return false;
            }
        }
        builder->append(expression->path->name);
        return false;
    }
    bool preorder(const IR::SwitchStatement *statement) override { return illegal(statement); }
    bool preorder(const IR::IfStatement *statement) override { return illegal(statement); }
    bool preorder(const IR::BaseAssignmentStatement *statement) override {
        return illegal(statement);
    }
    bool preorder(const IR::ReturnStatement *statement) override { return illegal(statement); }
    bool preorder(const IR::ExitStatement *statement) override { return illegal(statement); }
    bool preorder(const IR::MethodCallStatement *statement) override {
        LOG5("Calculate OutHeaderSize");
        auto &p4lib = P4::P4CoreLibrary::instance();

        auto mi = P4::MethodInstance::resolve(statement->methodCall, refMap, typeMap);
        auto method = mi->to<P4::ExternMethod>();
        if (method == nullptr) return illegal(statement);

        auto declType = method->originalExternType;
        if (declType->name.name != p4lib.packetOut.name ||
            method->method->name.name != p4lib.packetOut.emit.name ||
            method->expr->arguments->size() != 1) {
            return illegal(statement);
        }

        auto h = method->expr->arguments->at(0);
        auto type = typeMap->getType(h);
        auto ht = type->to<IR::Type_Header>();
        if (ht == nullptr) {
            ::P4::error(ErrorType::ERR_UNSUPPORTED_ON_TARGET, "Cannot emit a non-header type %1%",
                        h);
            return false;
        }
        unsigned width = ht->width_bits();

        builder->append("if (");
        visit(h);
        builder->append(".ebpf_valid) ");
        builder->newline();
        builder->emitIndent();
        builder->appendFormat("%s += %d;", program->outerHdrLengthVar.c_str(), width);
        builder->newline();
        return false;
    }

    void substitute(const IR::Parameter *p, const IR::Parameter *with) {
        substitution.emplace(p, with);
    }
};

UBPFDeparserTranslationVisitor::UBPFDeparserTranslationVisitor(const UBPFDeparser *deparser)
    : CodeGenInspector(deparser->program->refMap, deparser->program->typeMap),
      deparser(deparser),
      p4lib(P4::P4CoreLibrary::instance()) {
    setName("UBPFDeparserTranslationVisitor");
}

void UBPFDeparserTranslationVisitor::compileEmitField(const IR::Expression *expr, cstring field,
                                                      unsigned alignment, EBPF::EBPFType *type) {
    auto et = type->to<EBPF::IHasWidth>();
    if (et == nullptr) {
        ::P4::error(ErrorType::ERR_UNSUPPORTED_ON_TARGET,
                    "Only headers with fixed widths supported %1%", expr);
        return;
    }

    unsigned widthToEmit = et->widthInBits();

    auto program = deparser->program;

    if (alignment == 0 && widthToEmit % 8 == 0 && widthToEmit <= 64) {
        // The field is made of whole bytes, so write it with as few stores as possible. The C
        // compiler does not merge the stores of single bytes.
        unsigned left = widthToEmit;
        while (left > 0) {
            unsigned storeSize = left >= 64 ? 64 : left >= 32 ? 32 : left >= 16 ? 16 : 8;
            const char *write = storeSize == 64   ? "write_dword"
                                : storeSize == 32 ? "write_word"
                                : storeSize == 16 ? "write_half"
                                                  : "write_byte";
            const char *convert = storeSize == 64   ? "htonll"
                                  : storeSize == 32 ? "htonl"
                                  : storeSize == 16 ? "bpf_htons"
                                                    : "";
            unsigned offset = (widthToEmit - left) / 8;
            left -= storeSize;
            builder->emitIndent();
            builder->appendFormat("%s(%s, BYTES(%s) + %d, %s(", write,
                                  program->packetStartVar.c_str(), program->offsetVar.c_str(),
                                  offset, convert);
            visit(expr);
            builder->appendFormat(".%v", field);
            if (left != 0) builder->appendFormat(" >> %d", left);
            builder->append("))");
            builder->endOfStatement(true);
        }
        builder->emitIndent();
        builder->appendFormat("%s += %d", program->offsetVar.c_str(), widthToEmit);
        builder->endOfStatement(true);
        builder->newline();
        return;
    }

    unsigned loadSize = 0;
    cstring swap = ""_cs;
    if (widthToEmit <= 8) {
        loadSize = 8;
    } else if (widthToEmit <= 16) {
        swap = "bpf_htons"_cs;
        loadSize = 16;
    } else if (widthToEmit <= 32) {
        swap = "htonl"_cs;
        loadSize = 32;
    } else if (widthToEmit <= 64) {
        swap = "htonll"_cs;
        loadSize = 64;
    }
    unsigned bytes = ROUNDUP(widthToEmit, 8);
    unsigned shift =
        widthToEmit < 8 ? (loadSize - alignment - widthToEmit) : (loadSize - widthToEmit);

    // Convert a copy of the field to network byte order: the deparser can emit the header again.
    cstring value = EBPF::EBPFModel::reserved("value"_cs);
    if (!swap.isNullOrEmpty()) {
        builder->emitIndent();
        builder->blockStart();
        builder->emitIndent();
        builder->appendFormat("uint%u_t %v = %v(", loadSize, value, swap);
        visit(expr);
        builder->appendFormat(".%v", field);
        if (shift != 0) builder->appendFormat(" << %d", shift);
        builder->append(")");
        builder->endOfStatement(true);
    }

    unsigned bitsInFirstByte = widthToEmit % 8;
    if (bitsInFirstByte == 0) bitsInFirstByte = 8;
    unsigned bitsInCurrentByte = bitsInFirstByte;
    unsigned left = widthToEmit;

    for (unsigned i = 0; i < (widthToEmit + 7) / 8; i++) {
        builder->emitIndent();
        builder->appendFormat("%s = ((char*)(&", program->byteVar.c_str());
        if (swap.isNullOrEmpty()) {
            visit(expr);
            builder->appendFormat(".%v", field);
        } else {
            builder->append(value);
        }
        builder->appendFormat("))[%d]", i);
        builder->endOfStatement(true);

        unsigned freeBits = alignment != 0 ? (8 - alignment) : 8;
        bitsInCurrentByte = left >= 8 ? 8 : left;
        unsigned bitsToWrite = bitsInCurrentByte > freeBits ? freeBits : bitsInCurrentByte;
        BUG_CHECK((bitsToWrite > 0) && (bitsToWrite <= 8), "invalid bitsToWrite %d", bitsToWrite);
        builder->emitIndent();
        if (alignment == 0 && bitsToWrite == 8) {  // write whole byte
            builder->appendFormat(
                "write_byte(%s, BYTES(%s) + %d, (%s))", program->packetStartVar.c_str(),
                program->offsetVar.c_str(),
                widthToEmit > 64 ? bytes - i - 1 : i,  // reversed order for wider fields
                program->byteVar.c_str());
        } else {  // write partial
            shift = (8 - alignment - bitsToWrite);
            builder->appendFormat(
                "write_partial(%s + BYTES(%s) + %d, %d, %d, (%s >> %d))",
                program->packetStartVar.c_str(), program->offsetVar.c_str(),
                widthToEmit > 64 ? bytes - i - 1 : i,  // reversed order for wider fields
                bitsToWrite, shift, program->byteVar.c_str(),
                widthToEmit > freeBits ? alignment == 0 ? shift : alignment : 0);
        }
        builder->endOfStatement(true);
        left -= bitsToWrite;
        bitsInCurrentByte -= bitsToWrite;
        alignment = (alignment + bitsToWrite) % 8;
        bitsToWrite = (8 - bitsToWrite);

        if (bitsInCurrentByte > 0) {
            builder->emitIndent();
            if (bitsToWrite == 8) {
                builder->appendFormat(
                    "write_byte(%s, BYTES(%s) + %d + 1, (%s << %d))",
                    program->packetStartVar.c_str(), program->offsetVar.c_str(),
                    widthToEmit > 64 ? bytes - i - 1 : i,  // reversed order for wider fields
                    program->byteVar.c_str(), 8 - alignment % 8);
            } else {
                builder->appendFormat(
                    "write_partial(%s + BYTES(%s) + %d + 1, %d, %d, (%s))",
                    program->packetStartVar.c_str(), program->offsetVar.c_str(),
                    widthToEmit > 64 ? bytes - i - 1 : i,  // reversed order for wider fields
                    bitsToWrite, 8 + alignment - bitsToWrite, program->byteVar.c_str());
            }
            builder->endOfStatement(true);
            left -= bitsToWrite;
        }
        alignment = (alignment + bitsToWrite) % 8;
    }
    if (!swap.isNullOrEmpty()) builder->blockEnd(true);

    builder->emitIndent();
    builder->appendFormat("%s += %d", program->offsetVar.c_str(), widthToEmit);
    builder->endOfStatement(true);
    builder->newline();
}

void UBPFDeparserTranslationVisitor::compileEmit(const IR::Vector<IR::Argument> *args) {
    BUG_CHECK(args->size() == 1, "%1%: expected 1 argument for emit", args);

    auto expr = args->at(0)->expression;
    auto type = typeMap->getType(expr);
    auto ht = type->to<IR::Type_Header>();
    if (ht == nullptr) {
        ::P4::error(ErrorType::ERR_UNSUPPORTED_ON_TARGET, "Cannot emit a non-header type %1%",
                    expr);
        return;
    }

    builder->emitIndent();
    builder->append("if (");
    visit(expr);
    builder->append(".ebpf_valid) ");
    builder->blockStart();

    auto program = deparser->program;
    unsigned width = ht->width_bits();
    builder->emitIndent();
    builder->appendFormat("if (%s < BYTES(%s + %d)) ", program->lengthVar.c_str(),
                          program->offsetVar.c_str(), width);
    builder->blockStart();
    builder->emitIndent();
    builder->appendFormat("goto %s;", IR::ParserState::reject.c_str());
    builder->newline();
    builder->blockEnd(true);

    builder->emitIndent();
    builder->newline();

    // Skip the fields that the packet already contains. Fields that share a byte belong together:
    // skip either all of them or none.
    std::set<const IR::StructField *> toSkip;
    std::vector<const IR::StructField *> sharingBytes;
    bool unchanged = true;
    unsigned endOfField = 0;
    for (auto f : ht->fields) {
        sharingBytes.push_back(f);
        unchanged = unchanged && deparser->unchangedFields->isUnchanged(expr, f->name);
        endOfField += typeMap->widthBits(f->type, f, false);
        if (endOfField % 8 != 0) continue;
        if (unchanged) toSkip.insert(sharingBytes.begin(), sharingBytes.end());
        sharingBytes.clear();
        unchanged = true;
    }

    unsigned skippedBits = 0;
    auto advance = [&]() {
        if (skippedBits == 0) return;
        builder->emitIndent();
        builder->appendFormat("%s += %d", program->offsetVar.c_str(), skippedBits);
        builder->endOfStatement(true);
        builder->newline();
        skippedBits = 0;
    };

    unsigned alignment = 0;
    for (auto f : ht->fields) {
        auto ftype = typeMap->getType(f);
        auto etype = UBPFTypeFactory::instance->create(ftype);
        auto et = etype->to<EBPF::IHasWidth>();
        if (et == nullptr) {
            ::P4::error(ErrorType::ERR_UNSUPPORTED_ON_TARGET,
                        "Only headers with fixed widths supported %1%", f);
            return;
        }
        if (toSkip.count(f) != 0) {
            skippedBits += et->widthInBits();
        } else {
            advance();
            compileEmitField(expr, f->name, alignment, etype);
        }
        alignment += et->widthInBits();
        alignment %= 8;
    }
    advance();

    builder->blockEnd(true);
}

bool UBPFDeparserTranslationVisitor::preorder(const IR::MethodCallExpression *expression) {
    auto mi = P4::MethodInstance::resolve(expression, deparser->program->refMap,
                                          deparser->program->typeMap);
    auto extMethod = mi->to<P4::ExternMethod>();

    if (extMethod != nullptr) {
        auto decl = extMethod->object;
        if (decl == deparser->packet_out) {
            if (extMethod->method->name.name == p4lib.packetOut.emit.name) {
                compileEmit(extMethod->expr->arguments);
                return false;
            }
        }
    }

    ::P4::error(ErrorType::ERR_UNEXPECTED, "Unexpected method call in deparser %1%", expression);
    return false;
}

bool UBPFDeparser::build() {
    auto pl = controlBlock->container->type->applyParams;
    if (pl->size() != 2) {
        ::P4::error(ErrorType::ERR_EXPECTED, "%1%: Expected deparser to have exactly 2 parameters",
                    controlBlock->getNode());
        return false;
    }

    auto it = pl->parameters.begin();
    packet_out = *it;
    ++it;
    headers = *it;

    codeGen = new UBPFDeparserTranslationVisitor(this);
    codeGen->substitute(headers, parserHeaders);

    unchangedFields = new UnchangedFields(
        program->refMap, program->typeMap, program->parser->parserBlock->container,
        program->control->controlBlock->container, controlBlock->container);

    return ::P4::errorCount() == 0;
}

void UBPFDeparser::emit(EBPF::CodeBuilder *builder) {
    builder->emitIndent();
    builder->appendFormat("int %s = 0", program->outerHdrLengthVar.c_str());
    builder->endOfStatement(true);

    auto ohs = new OutHeaderSize(program->refMap, program->typeMap,
                                 static_cast<const UBPFProgram *>(program));
    ohs->substitute(headers, parserHeaders);
    ohs->setBuilder(builder);

    builder->emitIndent();
    controlBlock->container->body->apply(*ohs);
    builder->newline();

    builder->emitIndent();
    builder->appendFormat("int %s = BYTES(%s) - BYTES(%s)", program->outerHdrOffsetVar.c_str(),
                          program->outerHdrLengthVar.c_str(), program->offsetVar.c_str());
    builder->endOfStatement(true);

    builder->emitIndent();
    builder->appendFormat("%s = ubpf_adjust_head(%s, %s)", program->packetStartVar.c_str(),
                          program->contextVar.c_str(), program->outerHdrOffsetVar.c_str());
    builder->endOfStatement(true);

    builder->emitIndent();
    builder->appendFormat("%s += %s", program->lengthVar.c_str(),
                          program->outerHdrOffsetVar.c_str());
    builder->endOfStatement(true);

    builder->emitIndent();
    builder->appendFormat("%s = 0", program->offsetVar.c_str());
    builder->endOfStatement(true);

    builder->emitIndent();
    builder->appendFormat("if (%s > 0) ", program->packetTruncatedSizeVar.c_str());
    builder->blockStart();
    builder->emitIndent();
    builder->appendFormat("%s -= ubpf_truncate_packet(%s, %s)", program->lengthVar.c_str(),
                          program->contextVar.c_str(), program->packetTruncatedSizeVar.c_str());
    builder->endOfStatement(true);
    builder->blockEnd(true);
    builder->emitIndent();
    builder->newline();

    codeGen->setBuilder(builder);
    controlBlock->container->body->apply(*codeGen);
}
}  // namespace P4::UBPF
