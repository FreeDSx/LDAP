<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Backend\Write\Schema;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SchemaRuleException;
use FreeDSx\Ldap\Exception\SchemaValidationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Schema\Validation\RuleViolation;
use FreeDSx\Ldap\Schema\Validation\SchemaValidator;
use FreeDSx\Ldap\Schema\Validation\SchemaWrite;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;

/**
 * Decides whether a write proceeds: each schema violation by the rule it breaks, and backend limits nothing waives.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SchemaViolationGate
{
    use DerivedAttributeTrait;

    private const FINGERPRINT_PATTERN = '/\A[0-9A-F]{2}(?::[0-9A-F]{2}){31}\z/';

    public function __construct(
        private SchemaValidator $validator,
        private LinkedAttributes $linked,
        private Schema $schema,
        private EntrySizeLimit $entrySize,
    ) {}

    /**
     * @throws OperationException
     */
    public function assertAddAllowed(
        Entry $entry,
        WriteContext $context,
    ): void {
        $this->assertAllowed(
            SchemaWrite::add(
                $entry,
                $context->isSystem(),
            ),
            $context,
            0,
        );
    }

    /**
     * @param int $sizeBefore The entry's size before the changes, as {@see EntrySizeLimit::sizeOf()} measures it.
     *
     * @throws OperationException
     */
    public function assertModifyAllowed(
        UpdateCommand $command,
        Entry $updated,
        WriteContext $context,
        int $sizeBefore,
    ): void {
        $this->assertAllowed(
            SchemaWrite::modify(
                $updated,
                $command->changes,
                $context->isSystem(),
            ),
            $context,
            $sizeBefore,
        );
    }

    /**
     * @param int $sizeBefore The entry's size before the rename, as {@see EntrySizeLimit::sizeOf()} measures it.
     *
     * @throws OperationException
     */
    public function assertMoveAllowed(
        Entry $moved,
        WriteContext $context,
        int $sizeBefore,
    ): void {
        $this->assertAllowed(
            SchemaWrite::modifyDn(
                $moved,
                $context->isSystem(),
            ),
            $context,
            $sizeBefore,
        );
    }

    /**
     * Only a user attribute held as written can name an entry, whatever the mode allows.
     *
     * @throws OperationException
     */
    public function assertCanNameBy(Rdn $rdn): void
    {
        foreach ($rdn->getAll() as $component) {
            $this->assertCanName($component->getName());
        }
    }

    /**
     * @throws OperationException
     */
    private function assertAllowed(
        SchemaWrite $write,
        WriteContext $context,
        int $sizeBefore,
    ): void {
        $this->assertDescriptionsStorable($write->entry);
        $this->assertTypesNamed($write);
        $this->assertOptionsNamed($write);
        $this->assertCredentialsUntagged($write);
        $this->assertFingerprintsMatchable($write);
        $this->assertRdnTypesDistinct($write);
        $this->assertNamedByUserAttributes($write);
        $this->assertServerOwnedUntouched($write);
        $this->assertOneEntryUuid($write);

        try {
            $this->validator->validate($write);
        } catch (SchemaValidationException $e) {
            $this->recordOrReject(
                $e,
                $context,
            );
        }
        $this->entrySize->assertWithin(
            $sizeBefore,
            $write->entry,
            $context,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertDescriptionsStorable(Entry $entry): void
    {
        foreach ($entry->getAttributes() as $attribute) {
            $this->assertDescriptionStorable($attribute);
        }
    }

    /**
     * RFC 4512 2.5: a description names a type in printable ASCII, and the directory stores it only up to a length.
     *
     * @throws OperationException
     */
    private function assertDescriptionStorable(Attribute $attribute): void
    {
        $type = $attribute->getName();

        if ($type === '' || !Text::isPrintableAscii($type)) {
            throw new OperationException(
                'The attribute description names no type a schema can define.',
                ResultCode::UNDEFINED_ATTRIBUTE_TYPE,
            );
        }
        $length = strlen($attribute->getDescription());

        if ($length <= Attribute::MAX_DESCRIPTION_LENGTH) {
            return;
        }

        throw new OperationException(
            sprintf(
                'The attribute description is %d bytes, beyond the %d the directory stores.',
                $length,
                Attribute::MAX_DESCRIPTION_LENGTH,
            ),
            ResultCode::ADMIN_LIMIT_EXCEEDED,
        );
    }

    /**
     * RFC 4512 2.5: a written type is a descriptor or a numeric OID, whatever the mode allows.
     *
     * @throws OperationException
     */
    private function assertTypesNamed(SchemaWrite $write): void
    {
        foreach ($write->suppliedNames() as $name) {
            if (Attribute::isValidDescription($name)) {
                continue;
            }

            throw new OperationException(
                'An attribute type is neither a name nor a numeric OID.',
                ResultCode::UNDEFINED_ATTRIBUTE_TYPE,
            );
        }
    }

    /**
     * RFC 4512 2.5: an attribute option is one or more letters, digits or hyphens, whatever the mode allows.
     *
     * @throws OperationException
     */
    private function assertOptionsNamed(SchemaWrite $write): void
    {
        foreach (self::namedAttributes($write) as $attribute) {
            if (Attribute::isValidDescription($attribute->getDescription())) {
                continue;
            }

            // Only the checked type is named, as the option may hold any byte.
            throw new OperationException(
                sprintf(
                    'The "%s" attribute description holds an option that is not letters, digits and hyphens.',
                    $attribute->getName(),
                ),
                ResultCode::UNDEFINED_ATTRIBUTE_TYPE,
            );
        }
    }

    /**
     * What a bind checks is read without options, and a value under one would never be used.
     *
     * @throws OperationException
     */
    private function assertCredentialsUntagged(SchemaWrite $write): void
    {
        foreach (self::namedAttributes($write) as $attribute) {
            if (!$attribute->hasOptions() || !self::isCredential($attribute)) {
                continue;
            }

            throw new OperationException(
                sprintf(
                    'Attribute options are not allowed on %s.',
                    $attribute->getName(),
                ),
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
    }

    private static function isCredential(Attribute $attribute): bool
    {
        return $attribute->equals(new Attribute(AttributeTypeOid::NAME_USER_PASSWORD))
            || $attribute->equals(new Attribute(AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT));
    }

    /**
     * A fingerprint in any other form would match no certificate, whatever the mode allows.
     *
     * @throws OperationException
     */
    private function assertFingerprintsMatchable(SchemaWrite $write): void
    {
        $fingerprints = $write->entry
            ->get(AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT)
            ?->getValues() ?? [];

        foreach ($fingerprints as $fingerprint) {
            if (preg_match(self::FINGERPRINT_PATTERN, $fingerprint) === 1) {
                continue;
            }

            throw new OperationException(
                sprintf(
                    'A value of %s is not a SHA-256 fingerprint in upper case hex with a colon between each byte.',
                    AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT,
                ),
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
    }

    /**
     * @return list<Attribute>
     */
    private static function namedAttributes(SchemaWrite $write): array
    {
        return $write->operation === OperationType::Add
            ? array_values($write->entry->getAttributes())
            : array_values(array_map(
                static fn(Change $change): Attribute => $change->getAttribute(),
                $write->changes,
            ));
    }

    /**
     * An RDN may name each attribute type once, whatever the mode allows.
     *
     * @throws OperationException
     */
    private function assertRdnTypesDistinct(SchemaWrite $write): void
    {
        $dn = $write->entry->getDn();

        if (!$write->namesEntry() || $dn->isRootDse()) {
            return;
        }
        $seen = [];

        foreach ($dn->getRdn()->getAll() as $component) {
            $type = $this->typeIdentity($component->getName());

            if (isset($seen[$type])) {
                throw new OperationException(
                    'An RDN names the same attribute type more than once.',
                    ResultCode::INVALID_DN_SYNTAX,
                );
            }
            $seen[$type] = true;
        }
    }

    /**
     * The schema's OID for a type, or its folded name when the schema does not define it.
     */
    private function typeIdentity(string $name): string
    {
        $folded = Attribute::normalizeName($name);

        return $this->schema->getAttributeType($folded)->oid ?? $folded;
    }

    /**
     * @throws OperationException
     */
    private function assertNamedByUserAttributes(SchemaWrite $write): void
    {
        $dn = $write->entry->getDn();

        if (!$write->namesEntry() || $dn->isRootDse()) {
            return;
        }

        $this->assertCanNameBy($dn->getRdn());
    }

    /**
     * @throws OperationException
     */
    private function assertCanName(string $name): void
    {
        if ($this->schema->isOperational($name)) {
            self::refuseNaming(
                'operational',
                $name,
            );
        }
        if ($this->isLinkedType($name)) {
            self::refuseNaming(
                'linked',
                $name,
            );
        }
        // A DN is disclosed wherever its entry is, so a value withheld from readers can never be part of one.
        if ($this->schema->isConfidential($name)) {
            self::refuseNaming(
                'confidential',
                $name,
            );
        }
    }

    /**
     * A linked value follows the entry it names, which would change the RDN without a rename.
     */
    private function isLinkedType(string $name): bool
    {
        return $this->schema->getAttributeType(Attribute::normalizeName($name))?->isLinked() === true;
    }

    /**
     * @throws OperationException
     */
    private static function refuseNaming(
        string $kind,
        string $name,
    ): never {
        throw new OperationException(
            sprintf(
                'The %s attribute "%s" cannot name an entry.',
                $kind,
                $name,
            ),
            ResultCode::NAMING_VIOLATION,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertServerOwnedUntouched(SchemaWrite $write): void
    {
        foreach ($write->suppliedNames() as $name) {
            if (!$this->isServerOwned($name, $write->operation)) {
                continue;
            }

            $message = sprintf(
                'The attribute "%s" is maintained by the server and cannot be written.',
                $name,
            );

            // Other directories assign a policy by writing this attribute.
            if (self::describesPolicyInEffect($name)) {
                $message .= sprintf(
                    ' Assign a password policy with "%s".',
                    PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                );
            }

            throw new OperationException(
                $message,
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
    }

    /**
     * An Add may still supply its entryUUID, since that is where an entry's identity begins.
     */
    private function isServerOwned(
        string $name,
        OperationType $operation,
    ): bool {
        if ($operation !== OperationType::Add && self::namesEntryUuid($name)) {
            return true;
        }

        return self::describesAnyDerivedAttribute($name)
            || $this->linked->linkedBy($name) !== null;
    }

    /**
     * An entry is identified by one entryUUID: an Add may leave it to the server, and no other write may remove it.
     *
     * @throws OperationException
     */
    private function assertOneEntryUuid(SchemaWrite $write): void
    {
        $held = count($write->entry->get(AttributeTypeOid::NAME_ENTRY_UUID)?->getValues() ?? []);

        if ($held === 1 || ($held === 0 && $write->operation === OperationType::Add)) {
            return;
        }

        throw new OperationException(
            sprintf(
                'The attribute "%s" is maintained by the server and must hold exactly one value.',
                AttributeTypeOid::NAME_ENTRY_UUID,
            ),
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    private static function namesEntryUuid(string $name): bool
    {
        return Attribute::normalizeName($name) === strtolower(AttributeTypeOid::NAME_ENTRY_UUID);
    }

    /**
     * @throws SchemaRuleException
     */
    private function recordOrReject(
        SchemaValidationException $validation,
        WriteContext $context,
    ): void {
        $rejected = null;

        foreach ($validation->violations as $violation) {
            $disposition = $this->dispositionFor(
                $violation,
                $context,
            );
            $context->schemaViolations()->record(
                $violation,
                $disposition,
            );

            if ($disposition === SchemaViolationDisposition::Rejected) {
                $rejected ??= $violation;
            }
        }

        if ($rejected !== null) {
            throw new SchemaRuleException(
                $rejected,
                $context->schemaViolations(),
            );
        }
    }

    private function dispositionFor(
        RuleViolation $violation,
        WriteContext $context,
    ): SchemaViolationDisposition {
        if ($violation->rule->isRelaxableByControl() && $context->getControls()->has(Control::OID_RELAX_RULES)) {
            return SchemaViolationDisposition::RelaxedByControl;
        }

        if ($violation->rule->isRelaxableByPolicy() && $this->isLenient($context)) {
            return SchemaViolationDisposition::RelaxedByPolicy;
        }

        // Refusing password policy state would silently stop counting failed binds, and its policy bounds it already.
        if ($violation->rule->isValueCap() && $context->isBookkeeping()) {
            return SchemaViolationDisposition::RelaxedByPolicy;
        }

        return SchemaViolationDisposition::Rejected;
    }

    private function isLenient(WriteContext $context): bool
    {
        // Bookkeeping writes only server-built state, and any violation it meets was on the entry already.
        return $this->validator->mode() === SchemaValidationMode::Lenient
            || $context->bulkLoadOptions()?->ignoreValidation === true
            || $context->isBookkeeping();
    }
}
