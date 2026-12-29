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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriterStanding;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;

use function sprintf;

/**
 * Keeps the administrators and their groups at the DNs they are known by, and other entries from taking those.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AdministratorEntryGuard
{
    public function __construct(
        private ReadEntryInterface $storage,
        private AccessSection $section,
        private AttributeTypeSpelling $spelling,
        private WriterStanding $writer,
        private AdministratorGroupMembers $members,
    ) {}

    /**
     * @throws OperationException when the settings name the DN and the writer is no administrator
     */
    public function assertMayAdd(
        Dn $dn,
        WriteContext $context,
    ): void {
        if ($context->isSystem()) {
            return;
        }

        foreach ($this->namedDNs($this->settings()) as $named) {
            if ($named->equals($dn) && !$this->writer->isAdministrator($context, $dn)) {
                self::refuse();
            }
        }
    }

    /**
     * @throws OperationException when it holds an entry the settings name, or an administrator and the writer is none
     */
    public function assertMayDelete(
        Dn $dn,
        WriteContext $context,
    ): void {
        if ($context->isSystem()) {
            return;
        }

        $settings = $this->settings();
        self::assertHoldsNone(
            $dn,
            $this->namedDNs($settings),
        );

        if ($this->writer->isAdministrator($context, $dn)) {
            return;
        }

        $this->assertCarriesNoMember(
            $settings,
            $dn,
        );
    }

    /**
     * @throws OperationException when it moves an entry the settings name, or the writer is no administrator and either DN holds one
     */
    public function assertMayMove(
        Dn $from,
        Dn $to,
        WriteContext $context,
    ): void {
        if ($context->isSystem() || $from->equals($to)) {
            return;
        }

        $settings = $this->settings();
        $namedDNs = $this->namedDNs($settings);
        self::assertHoldsNone(
            $from,
            $namedDNs,
        );

        if ($this->writer->isAdministrator($context, $to)) {
            return;
        }
        // The entries beneath the moved one arrive with it.
        if (self::holdsAny($to, $namedDNs)) {
            self::refuse();
        }

        $this->assertCarriesNoMember(
            $settings,
            $from,
            $to,
        );
    }

    /**
     * @throws OperationException
     */
    private function settings(): AccessSettings
    {
        $entry = $this->storage->find($this->section->dn()->normalize());

        if ($entry === null) {
            return new AccessSettings();
        }

        try {
            return $this->section->settingsOf($entry);
        } catch (InvalidArgumentException $e) {
            throw new OperationException(
                'The access settings could not be read.',
                ResultCode::UNAVAILABLE,
                $e,
            );
        }
    }

    /**
     * @return list<Dn>
     */
    private function namedDNs(AccessSettings $settings): array
    {
        return [
            ...$this->respelled($settings->getAdministrators()),
            ...$this->respelled($settings->getAdministratorGroups()),
        ];
    }

    /**
     * @param list<string> $names
     *
     * @return list<Dn>
     */
    private function respelled(array $names): array
    {
        $respelled = [];

        foreach ($names as $name) {
            $respelled[] = $this->spelling->dn(new Dn($name));
        }

        return $respelled;
    }

    /**
     * @throws AccessDeniedException
     */
    private function assertCarriesNoMember(
        AccessSettings $settings,
        Dn $dn,
        ?Dn $newDn = null,
    ): void {
        // An entry on its own is already decided by the access rules.
        if (!$this->storage->hasChildren($dn->normalize())) {
            return;
        }

        $isHeld = $this->members->areWithin(
            $this->respelled($settings->getAdministratorGroups()),
            $dn,
            // A group can still list a member beneath the new name after its entry was moved away.
            $newDn ?? $dn,
        );

        if ($isHeld) {
            self::refuse();
        }
    }

    /**
     * @param list<Dn> $namedDNs
     */
    private static function holdsAny(
        Dn $base,
        array $namedDNs,
    ): bool {
        foreach ($namedDNs as $named) {
            if ($named->isDescendantOf($base)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<Dn> $namedDNs
     *
     * @throws OperationException
     */
    private static function assertHoldsNone(
        Dn $base,
        array $namedDNs,
    ): void {
        if (!self::holdsAny($base, $namedDNs)) {
            return;
        }

        throw new OperationException(
            sprintf(
                'The entry, or one beneath it, is named in "%s". Remove it from there first.',
                ConfigDn::Access->value,
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    /**
     * @throws AccessDeniedException
     */
    private static function refuse(): never
    {
        throw new AccessDeniedException(BuiltInRule::AdministratorEntries->value);
    }
}
