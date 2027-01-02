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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\Request\CompareRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Operation\CompareOperationResult;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Answers a CompareRequest against the backend.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerCompareHandler implements ServerProtocolHandlerInterface
{
    public function __construct(
        private ReadBackendInterface $backend,
        private AssertionEvaluator $assertions,
        private WithheldAttributePolicy $withheld,
        private AccessControlInterface $accessControl,
        private LinkedAttributes $linked,
        private EffectivePolicyAttribute $effectivePolicy,
        private ResponseFactory $responseFactory = new ResponseFactory(),
    ) {}

    /**
     * {@inheritDoc}
     *
     * @throws EncoderException
     * @throws OperationException
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $request = $message->getRequest();

        if (!$request instanceof CompareRequest) {
            throw new RuntimeException(sprintf(
                'Expected a compare request, but got %s.',
                $request::class,
            ));
        }

        // The assertion and the comparison are answered from one read of the entry (RFC 4528 §3).
        $entry = $this->backend->getOrFail($request->getDn());
        $this->assertions->assertSatisfiedBy(
            $entry,
            $message->controls(),
            $token,
        );

        $match = $this->matches(
            $entry,
            $request->getFilter(),
            $token,
        );

        return ResponseStream::of(
            [$this->responseFactory->getStandardResponse(
                $message,
                $match
                    ? ResultCode::COMPARE_TRUE
                    : ResultCode::COMPARE_FALSE,
            )],
            CompareOperationResult::completed(
                $message,
                $match,
            ),
        );
    }

    /**
     * @throws OperationException
     */
    private function matches(
        Entry $entry,
        EqualityFilter $filter,
        TokenInterface $token,
    ): bool {
        // Values the identity may read are compared, even when it may not filter on them.
        if ($this->withheld->isWithheldFromResult($filter->getAttribute(), $token)) {
            return false;
        }
        if ($this->effectivePolicy->answers($filter)) {
            return $this->effectivePolicy->matches(
                $entry,
                $filter,
                $token,
            );
        }
        $scope = $this->accessControl->readScope($token);

        return $this->backend->compare(
            $scope->readable($entry),
            $filter,
            $this->withheldLinks(
                $scope,
                $entry->getDn(),
                $filter->getAttribute(),
            ),
        );
    }

    /**
     * @return array<string, true>
     */
    private function withheldLinks(
        ReadScopeInterface $scope,
        Dn $dn,
        string $attribute,
    ): array {
        $withheld = [];

        foreach ($this->linked->heldApartUnder($attribute) as $description) {
            $type = Attribute::normalizeName($description);

            if (!$scope->isReadableOn($type, $dn)) {
                $withheld[$type] = true;
            }
        }

        return $withheld;
    }
}
