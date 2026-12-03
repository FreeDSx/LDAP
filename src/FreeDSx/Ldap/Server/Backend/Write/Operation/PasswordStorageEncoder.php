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
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use SensitiveParameter;

use function in_array;
use function sprintf;

/**
 * Encodes each newly supplied cleartext userPassword value under the configured storage scheme, in place.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordStorageEncoder
{
    public function __construct(private PasswordStorageService $storage) {}

    /**
     * @param list<string> $heldBefore The values the entry already held, which keep their stored form.
     *
     * @throws OperationException
     */
    public function encode(
        Entry $entry,
        array $heldBefore,
    ): void {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);

        foreach ($entry->getAttributes() as $attribute) {
            if ($attribute->equals($password)) {
                $this->encodeAttribute(
                    $attribute,
                    $heldBefore,
                );
            }
        }
    }

    /**
     * @param list<string> $heldBefore
     *
     * @throws OperationException
     */
    private function encodeAttribute(
        Attribute $attribute,
        array $heldBefore,
    ): void {
        $values = [];

        foreach ($attribute->getValues() as $value) {
            $values[] = $this->encoded(
                $value,
                $heldBefore,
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
    ): string {
        if ($value === '' || $this->storage->hasScheme($value) || in_array($value, $heldBefore, true)) {
            return $value;
        }
        $this->assertHashable($value);

        return $this->storage->encode($value);
    }

    /**
     * @throws OperationException
     */
    private function assertHashable(
        #[SensitiveParameter]
        string $value,
    ): void {
        if ($this->storage->isHashable($value)) {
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
