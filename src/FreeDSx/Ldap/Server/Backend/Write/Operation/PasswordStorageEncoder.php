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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageServices;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use SensitiveParameter;

use function in_array;
use function sprintf;

/**
 * Encodes each newly supplied cleartext userPassword value under the scheme that governs the entry, in place.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordStorageEncoder
{
    public function __construct(
        private PasswordStorageServices $services,
        private PasswordStorageSelector $selector,
    ) {}

    /**
     * @param list<string> $heldBefore The values the entry already held, which keep their stored form.
     *
     * @throws OperationException
     */
    public function encode(
        Entry $entry,
        array $heldBefore,
        WriteContext $context,
    ): void {
        // The governing scheme is resolved once, and only when there is a cleartext value to encode.
        if (!$this->hasEncodableValue($entry, $heldBefore)) {
            return;
        }

        $service = $this->serviceFor(
            $entry,
            $context,
        );
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);

        foreach ($entry->getAttributes() as $attribute) {
            if ($attribute->equals($password)) {
                $this->encodeAttribute(
                    $attribute,
                    $heldBefore,
                    $service,
                );
            }
        }
    }

    /**
     * A bulk load keeps the server default; a client write uses the scheme the entry's policy selects.
     */
    private function serviceFor(
        Entry $entry,
        WriteContext $context,
    ): PasswordStorageService {
        if ($context->bulkLoadOptions() !== null) {
            return $this->services->default();
        }

        return $this->selector->serviceFor($entry);
    }

    /**
     * @param list<string> $heldBefore
     */
    private function hasEncodableValue(
        Entry $entry,
        array $heldBefore,
    ): bool {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);

        foreach ($entry->getAttributes() as $attribute) {
            if (!$attribute->equals($password)) {
                continue;
            }

            foreach ($attribute->getValues() as $value) {
                if ($this->isEncodable($value, $heldBefore)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param list<string> $heldBefore
     *
     * @throws OperationException
     */
    private function encodeAttribute(
        Attribute $attribute,
        array $heldBefore,
        PasswordStorageService $service,
    ): void {
        $values = [];

        foreach ($attribute->getValues() as $value) {
            $values[] = $this->encoded(
                $value,
                $heldBefore,
                $service,
            );
        }

        $attribute->set(...$values);
    }

    /**
     * A value already held, empty, or already carrying a scheme keeps its form; bare cleartext is encoded.
     *
     * @param list<string> $heldBefore
     *
     * @throws OperationException
     */
    private function encoded(
        #[SensitiveParameter]
        string $value,
        array $heldBefore,
        PasswordStorageService $service,
    ): string {
        if (!$this->isEncodable($value, $heldBefore)) {
            return $value;
        }
        $this->assertHashable(
            $value,
            $service,
        );

        return $service->encode($value);
    }

    /**
     * A supplied bare-cleartext value, i.e. one the entry did not already hold and that carries no scheme.
     *
     * @param list<string> $heldBefore
     */
    private function isEncodable(
        #[SensitiveParameter]
        string $value,
        array $heldBefore,
    ): bool {
        return $value !== ''
            && !$this->services->default()->hasScheme($value)
            && !in_array($value, $heldBefore, true);
    }

    /**
     * @throws OperationException
     */
    private function assertHashable(
        #[SensitiveParameter]
        string $value,
        PasswordStorageService $service,
    ): void {
        if ($service->isHashable($value)) {
            return;
        }

        throw new OperationException(
            sprintf(
                'The configured scheme cannot encode the "%s" value in full.',
                AttributeTypeOid::NAME_USER_PASSWORD,
            ),
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }
}
