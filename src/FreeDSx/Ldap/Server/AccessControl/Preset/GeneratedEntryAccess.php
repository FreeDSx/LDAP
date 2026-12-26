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

namespace FreeDSx\Ldap\Server\AccessControl\Preset;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\EveryIdentitySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\DnTargetMatcher;
use FreeDSx\Ldap\Server\GeneratedEntry;

use function array_unshift;

/**
 * Restricts searches of a server-generated entry to a subject, or to nobody, ahead of any earlier rule for that entry.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class GeneratedEntryAccess implements AclPresetInterface
{
    private function __construct(
        private GeneratedEntry $entry,
        private ?SubjectMatcherInterface $subject,
        private ?string $name = null,
    ) {}

    /**
     * Searches of cn=monitor for the subject only, or for nobody when it is null.
     *
     * @param ?string $name The name a denial reports the rules by, or null for none.
     */
    public static function monitor(
        ?SubjectMatcherInterface $subject,
        ?string $name = null,
    ): self {
        return new self(
            GeneratedEntry::Monitor,
            $subject,
            $name,
        );
    }

    /**
     * Searches of the subschema subentry for the subject only, or for nobody when it is null.
     */
    public static function subschema(?SubjectMatcherInterface $subject): self
    {
        return new self(
            GeneratedEntry::Subschema,
            $subject,
        );
    }

    public function applyTo(AclRules $rules): AclRules
    {
        $target = new DnTargetMatcher($this->entry->dn()->toString());
        $added = [
            OperationRule::deny(
                new EveryIdentitySubjectMatcher(),
                $target,
                OperationType::Search,
            )->named($this->name),
        ];

        if ($this->subject !== null) {
            array_unshift(
                $added,
                OperationRule::allow(
                    $this->subject,
                    $target,
                    OperationType::Search,
                )->named($this->name),
            );
        }

        return $rules->prepend(...$added);
    }
}
